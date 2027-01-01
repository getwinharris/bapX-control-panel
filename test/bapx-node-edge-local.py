"""Disposable CI-only Hestia edge + Node isolation fixture. No production issuer."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time

A="d639e085433a8660aecf191c3662ad9280fb70f7"
B="b2a2c856ffd3f0cec07caaadf3bb286da8a45f27"
PINS={"A":(A,"7e2d3f3fde0ad1ae18249d9174257fbbd975512c",b"Hello World!"),
      "B":(B,"a734b03a5b713da84ae9d4e605d0c076e4d3fdb7",b"Hello World")}
FILES={"package.json":"20a6152b3a103df16cea94e19031cad8024c4899",
       "LICENSE":"4b1ad51b2f0efc36f38aa3349a9f30fbd9217547"}
IMAGE="docker.io/library/node@sha256:d45d78e7929b46875bbd4e29bea672d5bc48186c6c3588306521c815e78352d6"
IMAGE_CONFIG="sha256:2f35c3d18013b7d65e31c40f0602e4c0a65a18efc65c16e2b98497f13f4da921"
IMAGE_MANIFEST="sha256:d45d78e7929b46875bbd4e29bea672d5bc48186c6c3588306521c815e78352d6"
VERIFIED_IMAGE_ID = None
PANEL="hestia-ci"
PANEL_SCRIPT="/hestiacp-git/.bapx-node-fixture/test/bapx-node-panel.py"
NS_PREFIX="bapx-node-edge-"
RELAY_UID=20001
WEB_GID=33
NODE_KEYS=("smart","pro","max","pro-side")
ANCHORS={"pro-static":"static","max-php":"php"}

def need(ok,msg):
    if not ok: raise RuntimeError(msg)

def run(*args,success=True,timeout=45,data=None):
    try:
        r=subprocess.run([str(a) for a in args],input=data,capture_output=True,timeout=timeout)
    except (OSError,subprocess.TimeoutExpired) as e:
        raise RuntimeError(f"{args[0]} failed: {type(e).__name__}") from None
    # Only fixed, no-credential commands. Do not emit subprocess arguments or
    # stdout indiscriminately (panel bootstrap has disposable credentials).
    if success and r.returncode:
        safe = [x for x in r.stderr.decode(errors="replace").splitlines() if "RuntimeError:" in x or x.startswith("Error response from daemon:")]
        raise RuntimeError(f"{args[0]} operation failed ({r.returncode}): {' '.join(safe)[:220]}")
    return r

def docker(*args,**kw):
    return run("docker",*args,**kw)

def panel(*args,success=True):
    return docker("exec","-e","BAPX_DISPOSABLE_HOSTING_TEST=1","-e","BAPX_DISPOSABLE_API_TEST=1",
                  "-e","BAPX_FIXTURE_SOURCE_SHA=d84cc0afba6e5ee785009aa04569d8a017e86a4a",
                  PANEL,"python3","-B",PANEL_SCRIPT,*args,success=success,timeout=400)

def inspect(name):
    return json.loads(docker("inspect",name).stdout)[0]

def verified_image_ref(value):
    return value in {f"{repo}@{IMAGE_MANIFEST}" for repo in
                     ("node","library/node","docker.io/library/node","index.docker.io/library/node")}

def verify_image_archive(archive):
    """Prove manifest origin and actual saved immutable config. Docker 29's
    containerd store uses manifest ID; classic uses image-config digest."""
    image=inspect(IMAGE)
    effective_id=image["Id"]
    need(effective_id in {IMAGE_CONFIG,IMAGE_MANIFEST},
         "Unrecognized effective Docker image identity")
    need(any(verified_image_ref(x) for x in image.get("RepoDigests",[])) and
         image["Os"]=="linux" and image["Architecture"]=="amd64" and
         "NODE_VERSION=24.18.0" in image["Config"]["Env"],
         "Exact official repository digest or platform/version absent")
    need(archive.is_file() and not archive.is_symlink(), "Missing saved local image archive")
    def file_digest(data):return "sha256:"+hashlib.sha256(data).hexdigest()
    def valid_path(value):
        return isinstance(value,str) and not value.startswith("/") and ".." not in Path(value).parts
    with tarfile.open(archive,"r:") as source:
        entries={}
        for member in source.getmembers():
            name=member.name.removeprefix("./")
            need(valid_path(name) and name not in entries,"Unsafe/duplicate archive path")
            entries[name]=member
        def read(name):
            need(valid_path(name) and name in entries,"Saved image metadata missing")
            member=entries[name]
            need(member.isfile() and 0<member.size<=4*1024*1024,"Invalid saved image metadata")
            stream=source.extractfile(member)
            need(stream is not None,"Missing saved metadata bytes")
            with stream:return stream.read()
        def layer_hash(name,uncompressed=False):
            need(valid_path(name) and name in entries and entries[name].isfile(),"Missing saved image layer")
            member=entries[name]
            need(0<member.size<=512*1024*1024,"Unexpected saved layer size")
            stream=source.extractfile(member)
            need(stream is not None,"Missing saved layer bytes")
            h=hashlib.sha256(); total=0
            with stream:
                first=stream.read(2);stream.seek(0)
                contents=gzip.GzipFile(fileobj=stream) if uncompressed and first==b"\x1f\x8b" else stream
                while chunk:=contents.read(1024*1024):
                    total+=len(chunk);need(total<=1024*1024*1024,"Unexpected decompressed layer size");h.update(chunk)
                if contents is not stream:contents.close()
            return "sha256:"+h.hexdigest()
        def check_config(data):
            need(file_digest(data)==IMAGE_CONFIG,"Saved image config digest differs from official config")
            config=json.loads(data)
            need(config["architecture"]=="amd64" and config["os"]=="linux" and
                 "NODE_VERSION=24.18.0" in config["config"]["Env"] and
                 len(config["rootfs"]["diff_ids"])==5,"Saved image config platform/layer mismatch")
            return config["rootfs"]["diff_ids"]
        legacy=False
        oci=False
        exact_oci=False
        if "manifest.json" in entries:
            rows=json.loads(read("manifest.json"))
            need(isinstance(rows,list) and len(rows)==1,"Ambiguous saved legacy image manifest")
            row=rows[0]
            config_name=row["Config"]
            legacy_diff_ids=check_config(read(config_name))
            legacy_layers=row["Layers"]
            need(isinstance(row["Layers"],list) and len(row["Layers"])==5 and
                 all(valid_path(p) and p in entries and entries[p].isfile() for p in row["Layers"]),
                 "Saved legacy manifest missing layer content")
            legacy=True
        if "index.json" in entries:
            index=json.loads(read("index.json"))
            descriptors=index.get("manifests",[])
            # The exact single-platform pull has one stored image manifest.
            # It may also have an explicit platform record.
            selected=[x for x in descriptors if x.get("platform",{}).get("architecture","amd64")=="amd64"
                      and x.get("platform",{}).get("os","linux")=="linux"]
            need(len(selected)==1,"Ambiguous saved OCI image manifest")
            descriptor=selected[0]["digest"]
            need(re.fullmatch(r"sha256:[0-9a-f]{64}",descriptor) is not None,
                 "Invalid saved OCI manifest digest")
            manifest_data=read("blobs/sha256/"+descriptor.split(":")[1])
            need(file_digest(manifest_data)==descriptor,"Saved OCI manifest bytes differ from its descriptor")
            manifest=json.loads(manifest_data)
            need(manifest.get("config",{}).get("digest")==IMAGE_CONFIG,
                 "Saved OCI manifest refers to different config")
            check_config(read("blobs/sha256/"+IMAGE_CONFIG.split(":")[1]))
            need(len(manifest.get("layers",[]))==5 and all(
                 re.fullmatch(r"sha256:[0-9a-f]{64}", x.get("digest","")) and
                 ("blobs/sha256/"+x["digest"].split(":")[1]) in entries
                 for x in manifest["layers"]), "Saved OCI layer entries missing")
            for descriptor_layer in manifest["layers"]:
                layer_name="blobs/sha256/"+descriptor_layer["digest"].split(":")[1]
                need(layer_hash(layer_name)==descriptor_layer["digest"],"Saved OCI layer bytes fail digest")
            oci=True
            exact_oci=descriptor==IMAGE_MANIFEST
            # Legacy exports can generate a tar-specific manifest. An engine
            # identifying the image by official manifest must preserve that
            # exact manifest in its local OCI export, never a substitute.
            need(exact_oci or (effective_id==IMAGE_CONFIG and legacy),
                 "Saved OCI manifest does not preserve exact pulled identity")
        need(legacy or oci, "Saved image does not contain verifiable manifest metadata")
        if legacy and not oci:
            for layer_name,diff_id in zip(legacy_layers,legacy_diff_ids,strict=True):
                need(layer_hash(layer_name,uncompressed=True)==diff_id,"Saved legacy layer bytes fail config diff ID")
        need(effective_id!=IMAGE_MANIFEST or exact_oci,
             "Manifest-addressed Docker image has no exact saved OCI manifest")
    print(f"PASS verified official Node image: local ID {effective_id}, RepoDigest {IMAGE_MANIFEST}, "
          f"saved config {IMAGE_CONFIG}, legacy={legacy}, oci={oci}, exactOfficialManifest={exact_oci}",flush=True)
    return effective_id

def safe_root(path):
    need(path.is_dir() and not path.is_symlink() and path.stat().st_uid==0,
         "Unsafe operator fixture directory")

def subdir(path,owner=0,group=0,mode=0o700):
    path.mkdir(mode=mode)
    os.chown(path,owner,group);path.chmod(mode)
    need(not path.is_symlink() and stat.S_IMODE(path.stat().st_mode)==mode,"Unexpected directory permissions")
    return path

def blob(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest()

def read_source(repo,revision):
    commit,index_hash,body=PINS[revision]
    git=lambda *a: run("git","-c",f"safe.directory={repo}","-C",repo,*a).stdout
    need(git("rev-parse","HEAD").decode().strip()==commit,"Unexpected pinned Git revision")
    verified={}
    for name,sha in {**FILES,"index.js":index_hash}.items():
        data=git("show",f"{commit}:{name}")
        need(blob(data)==sha,"Git source/license hash mismatch")
        verified[name]=data
    need(b"MIT License" in verified["LICENSE"] and b"Microsoft Corporation" in verified["LICENSE"],
         "MIT source license notice missing")
    pkg=json.loads(verified["package.json"])
    need(not pkg.get("dependencies") and not pkg.get("devDependencies"),"Unexpected npm dependencies")
    return verified

def materialize(repo,release,revision):
    data=read_source(repo,revision)
    for name,contents in data.items():
        out=release/name
        out.write_bytes(contents);os.chown(out,0,0);out.chmod(0o444)
    release.chmod(0o555)
    return {name:hashlib.sha256(contents).hexdigest() for name,contents in data.items()}

def check_source(release,expected):
    need(set(x.name for x in release.iterdir())==set(expected),"Release material changed")
    for name,digest in expected.items():
        p=release/name
        need(not p.is_symlink() and p.stat().st_uid==0 and stat.S_IMODE(p.stat().st_mode)==0o444
             and hashlib.sha256(p.read_bytes()).hexdigest()==digest,"Immutable release bytes changed")

def verify_container(name, uid, gid, network, mounts, memory, nanos):
    x=inspect(name);h=x["HostConfig"];cfg=x["Config"]
    need(VERIFIED_IMAGE_ID is not None and x["Image"]==VERIFIED_IMAGE_ID and cfg["User"]==f"{uid}:{gid}" and verified_image_ref(cfg["Image"]),
         "Unexpected worker image or UID")
    need(not h["Privileged"] and h["ReadonlyRootfs"] and h["NetworkMode"]==network
         and "ALL" in h["CapDrop"] and not h.get("CapAdd") and any(x in {"no-new-privileges","no-new-privileges=true","no-new-privileges:true"} for x in h["SecurityOpt"])
         and h["PidsLimit"]==32 and h["Memory"]==memory and h["MemorySwap"]==memory
         and h["NanoCpus"]==nanos and not h.get("PortBindings")
         and h.get("PidMode") in {"",None} and h.get("IpcMode") in {"private","",None}
         and not h.get("Devices") and not h.get("DeviceRequests"), "Container policy mismatch")
    actual={m["Destination"]:(str(m["Source"]),m["RW"]) for m in x["Mounts"] if m["Type"]=="bind"}
    need(actual==mounts and all(m["Type"]=="bind" or m["Type"]=="tmpfs" and m["Destination"]=="/tmp" for m in x["Mounts"]),"Container sees an unexpected bind/volume")
    checks=docker("exec",name,"node","-e",
        "const f=require('node:fs');const s=f.readFileSync('/proc/self/status','utf8');"
        "if(!/^CapEff:\\s+0+$/m.test(s)||!/^NoNewPrivs:\\s+1$/m.test(s)||"
        "process.getuid()==0||f.existsSync('/var/run/docker.sock')||f.existsSync('/hestiacp-git')||"
        "f.existsSync('/root/.ssh'))process.exit(9);"
        "console.log(f.readlinkSync('/proc/self/ns/net'));console.log(f.readlinkSync('/proc/self/ns/pid'));").stdout.decode().splitlines()
    need(len(checks)==2 and checks[0].startswith("net:[") and checks[1].startswith("pid:["),"Missing namespace receipts")
    return checks

class Runner:
    def __init__(self,base,sites,source_a,source_b,relay):
        self.base=base;self.sites=sites;self.repos={"A":source_a,"B":source_b}
        self.relay=relay;self.active={};self.owned=set();self.prev={};self.material={};self.selectors={}
        self.private=subdir(base/"private");self.releases=subdir(base/"releases")
        self.sockets=base/"sockets"
        safe_root(self.sockets)
        need(self.sockets.stat().st_gid==WEB_GID and stat.S_IMODE(self.sockets.stat().st_mode)==0o750,"Bad root sockets")
        for name in NODE_KEYS:
            s=sites[name];owner=s["owner"];domain=s["domain"]
            need(re.fullmatch(r"bpxnd(?:smart|pro|max)",owner) and domain==f"bapx-node-{name}.test",
                 "Unexpected native identity")
            need(s["uid"]>999 and s["gid"]>999 and s["uid"]!=RELAY_UID and s["gid"]!=WEB_GID,"Unsafe native identity")
            ownerdir=self.sockets/owner
            if not ownerdir.exists():subdir(ownerdir,group=WEB_GID,mode=0o750)
            self.selectors[name]=subdir(ownerdir/domain,group=WEB_GID,mode=0o750)
            self.material[name]={}
            private=subdir(self.private/name,owner=s["uid"],group=s["gid"],mode=0o700)
            (private/"initial").write_bytes(f"private {name}\n".encode())
            os.chown(private/"initial",s["uid"],s["gid"]);(private/"initial").chmod(0o600)
            for rev in PINS:
                parent=self.releases/name
                if not parent.exists():subdir(parent,mode=0o755)
                dest=subdir(parent/rev,mode=0o755)
                self.material[name][rev]=materialize(self.repos[rev],dest,rev)

    def names(self,name,rev):
        return f"{NS_PREFIX}{name}-{rev.lower()}-app",f"{NS_PREFIX}{name}-{rev.lower()}-relay"

    def docker_run(self,name,uid,gid,net,memory,cpu,mounts,cmd,env=()):
        need(name.startswith(NS_PREFIX),"Unexpected container name")
        need(docker("inspect",name,success=False).returncode!=0,"Container collision")
        flags=["run","-d","--pull","never","--name",name,"--user",f"{uid}:{gid}",
               "--network",net,"--read-only","--cap-drop","ALL","--security-opt","no-new-privileges",
               "--pids-limit","32","--memory",memory,"--memory-swap",memory,"--cpus",cpu,
               "--ipc","private","--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
               "--env","HOME=/tmp"]
        for src,dest,rw in mounts:
            flags+=["--mount",f"type=bind,src={src},dst={dest}"+("" if rw else ",readonly")]
        for value in env:flags+=["--env",value]
        self.owned.add(name)
        docker(*flags,IMAGE,*cmd)

    def start(self,name,rev):
        need(name not in self.active and rev in PINS,"Duplicate or invalid active revision")
        s=self.sites[name];uid=s["uid"];gid=s["gid"]
        app,relay=self.names(name,rev)
        release=self.releases/name/rev
        private=self.private/name
        check_source(release,self.material[name][rev])
        sockdir=self.selectors[name]/rev
        if sockdir.exists():
            need(set(x.name for x in sockdir.iterdir()).issubset({"upstream.sock"}),"Unexpected relay files")
            old=sockdir/"upstream.sock"
            if os.path.lexists(old):
                need(stat.S_ISSOCK(old.lstat().st_mode),"Not a stale fixture socket")
                old.unlink()
        else:
            subdir(sockdir,owner=RELAY_UID,group=WEB_GID,mode=0o750)
        self.docker_run(app,uid,gid,"none","128m","0.25",
                        [(release,"/release",False),(private,"/private",True)],
                        ["node","/release/index.js"],["PORT=3000"])
        app_result=verify_container(app,uid,gid,"none",
                       {"/release":(str(release),False),"/private":(str(private),True)},128*1024*1024,250000000)
        # Get real response from the exact application inside its own netns.
        get="const h=require('http');const q=h.get('http://127.0.0.1:3000/',r=>{let b='';r.on('data',x=>b+=x);r.on('end',()=>{if(r.statusCode!==200)process.exit(7);process.stdout.write(b)})});q.on('error',()=>process.exit(8));q.setTimeout(1000,()=>q.destroy());"
        for i in range(20):
            receipt=docker("exec",app,"node","-e",get,success=False)
            if receipt.returncode==0:break
            time.sleep(.25)
        need(receipt.returncode==0 and receipt.stdout==PINS[rev][2],"Actual isolated app body mismatch")
        # No direct external interface, no public port; private markers belong
        # to the tenant and foreign paths/relay mounts never enter app.
        docker("exec",app,"node","-e",
               "const f=require('fs'),o=require('os');const n=Object.keys(o.networkInterfaces());"
               "if(n.some(x=>x!=='lo')||f.readFileSync('/private/initial','utf8')!==process.argv[1]||f.existsSync('/socket')||f.existsSync('/relay.mjs')||"
               "f.existsSync('/opt/bapx-node-fixture')||f.existsSync('/private/foreign-only'))process.exit(5);"
               "try{f.writeFileSync('/release/index.js','bad');process.exit(6)}catch(e){if(!['EROFS','EACCES'].includes(e.code))throw e;}",f"private {name}\n")
        self.docker_run(relay,RELAY_UID,WEB_GID,f"container:{app}","64m","0.10",
                        [(sockdir,"/socket",True),(self.relay,"/relay.mjs",False)],
                        ["node","/relay.mjs"],[f"BAPX_BINDING={name}:{rev}"])
        net=inspect(relay)["HostConfig"]["NetworkMode"]
        # Docker can normalize reference to container ID; both are valid only
        # when equal to the already inspected app ID.
        need(net in {f"container:{app}",f"container:{inspect(app)['Id']}"},"Relay joined wrong namespace")
        relay_result=verify_container(relay,RELAY_UID,WEB_GID,net,
                      {"/socket":(str(sockdir),True),"/relay.mjs":(str(self.relay),False)},64*1024*1024,100000000)
        need(relay_result[0]==app_result[0] and relay_result[1]!=app_result[1],
             "Relay namespace relation differs from planned network-only share")
        for other,info in self.active.items():
            need(info["net"]!=app_result[0] and info["pid"]!=app_result[1],"Other tenant shares namespace")
        docker("exec",relay,"node","-e",
               "const f=require('fs');if(f.existsSync('/release')||f.existsSync('/private')||f.existsSync('/var/run/docker.sock'))process.exit(9)")
        sock=sockdir/"upstream.sock"
        for i in range(20):
            if os.path.lexists(sock):break
            time.sleep(.25)
        st=sock.lstat();need(stat.S_ISSOCK(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(RELAY_UID,WEB_GID,0o660),"Unsafe relay socket")
        self.active[name]={"rev":rev,"app":app,"relay":relay,"net":app_result[0],"pid":app_result[1]}
        print(f"PASS real app {name} {rev}: exact Git bytes, UID {uid}:{gid}, isolated app#relay netns, no host port, private mounts",flush=True)

    def select(self,owner,name,rev):
        # Test-only operator selector; scope checked before filesystem mutation.
        if name not in self.active or self.sites[name]["owner"]!=owner or self.active[name]["rev"]!=rev:
            raise ValueError("owner/revision mismatch")
        path=self.selectors[name]
        need(path.stat().st_uid==0 and path.stat().st_gid==WEB_GID and stat.S_IMODE(path.stat().st_mode)==0o750,"Selector parent changed")
        dest=f"{rev}/upstream.sock"
        need(stat.S_ISSOCK((path/dest).lstat().st_mode),"No verified target socket")
        tmp=path/"select.tmp"
        need(not os.path.lexists(tmp),"Selector collision")
        tmp.symlink_to(dest)
        os.replace(tmp,path/"active.sock")
        need(os.readlink(path/"active.sock")==dest,"Wrong selector")
        self.prev[name]=rev

    def stop(self,name):
        item=self.active.pop(name)
        # Relay before application during ordinary stop; no concurrent writable
        # revision for the same site. Crash path kills application first.
        for c in (item["relay"],item["app"]):
            docker("rm","-f",c)
            self.owned.discard(c)

    def probe(self,name,rev,code=200,path="/"):
        r=panel("probe",name,rev,code,path)
        line=[x for x in r.stdout.decode().splitlines() if x.startswith("BAPX_TLS_PASS ")]
        need(len(line)==1,"No strict native HTTPS receipt")
        print(line[0],flush=True)

    def stable_siblings(self,except_name=None):
        for name in NODE_KEYS:
            if name!=except_name and name in self.active:
                self.probe(name,self.active[name]["rev"])
        for name,kind in ANCHORS.items():self.probe(name,kind)

    def deny_selector(self):
        path=self.selectors["pro"]/"active.sock"; before=os.readlink(path)
        for owner,name,rev in [(self.sites["smart"]["owner"],"pro","A"),
                               (self.sites["pro"]["owner"],"pro-side","B"),
                               (self.sites["pro"]["owner"],"pro","../B")]:
            try:self.select(owner,name,rev)
            except ValueError:pass
            else:raise RuntimeError("Forged fixture owner/revision selected")
        need(os.readlink(path)==before,"Denied selection changed active socket")
        print("PASS wrong owner/revision denied, selected root-owned socket unchanged",flush=True)

    def all(self):
        for name in NODE_KEYS:
            self.start(name,"A");self.select(self.sites[name]["owner"],name,"A")
        self.stable_siblings();self.deny_selector()
        print(panel("deny-cross-host").stdout.decode().strip(),flush=True)
        print(panel("verify-edge").stdout.decode().strip(),flush=True)
        for name in ("smart","pro","max"):
            owner=self.sites[name]["owner"]
            self.stop(name);self.start(name,"B");self.select(owner,name,"B")
            self.probe(name,"B");self.stable_siblings(name)
            item=self.active[name]
            docker("exec",item["app"],"node","-e",
                   "const f=require('fs');f.writeFileSync('/private/business',process.argv[1],{mode:0o600,flag:'wx'});",
                   f"fixture-newer-{name}")
            marker=self.private/name/"business"
            data=marker.read_bytes()
            need(data==f"fixture-newer-{name}".encode() and marker.stat().st_uid==self.sites[name]["uid"]
                 and stat.S_IMODE(marker.stat().st_mode)==0o600,"Private write fixture mismatch")
            # Other app's private mount is different and has no same-domain marker.
            for other in NODE_KEYS:
                if other==name:continue
                docker("exec",self.active[other]["app"],"node","-e",
                       "const f=require('fs');if(f.existsSync('/private/business')&&f.readFileSync('/private/business','utf8')===process.argv[1])process.exit(9);",data.decode())
            self.probe(name,"B",404,"/index.js");self.probe(name,"B",404,"/.git/config");self.probe(name,"B",404,"/private/business")
            docker("kill",item["app"])
            need(not inspect(item["app"])["State"]["Running"],"App failure injection did not stop process")
            self.probe(name,"B",502);self.stable_siblings(name)
            self.stop(name);self.start(name,"B");self.select(owner,name,"B")
            self.probe(name,"B");need(marker.read_bytes()==data,"Restart lost private marker")
            self.stop(name);self.start(name,"A");self.select(owner,name,"A")
            self.probe(name,"A");self.stable_siblings(name)
            need(marker.read_bytes()==data,"Rollback lost private marker")
            for rev in PINS:check_source(self.releases/name/rev,self.material[name][rev])
            print(f"PASS {name} genuine Git A/B/A including crash+restart, newer tenant marker, static/PHP/same-owner/foreign siblings unchanged",flush=True)
        print(panel("verify-edge").stdout.decode().strip(),flush=True)
        self.stable_siblings();self.deny_selector()
        print("PASS stock Hestia edge plus isolated Node app fixtures only; no paid/native Node lifecycle claim",flush=True)

    def cleanup(self):
        for name in list(self.active):
            self.stop(name)
        for c in sorted(self.owned,key=lambda x:x.endswith("-app")):
            docker("rm","-f",c,success=False)
        leftover=docker("ps","-a","--filter",f"name={NS_PREFIX}","--format","{{.Names}}").stdout.decode().strip()
        need(not leftover,"Disposable worker containers still exist")
        print("PASS all disposable Node app/relay containers removed",flush=True)

def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux"
         and os.environ.get("BAPX_DISPOSABLE_NODE_EDGE")=="1" and os.geteuid()==0,
         "Refusing outside explicitly opted-in GitHub disposable runner")
    base=Path(sys.argv[1]).resolve();a=Path(sys.argv[2]).resolve();b=Path(sys.argv[3]).resolve();relay=Path(sys.argv[4]).resolve()
    safe_root(base)
    need(base.name=="bapx-node-edge-data" and relay.is_file() and not relay.is_symlink(),"Unexpected fixture paths")
    global VERIFIED_IMAGE_ID
    VERIFIED_IMAGE_ID=verify_image_archive(Path(sys.argv[5]).resolve())
    # Root-owned copy, only this exact relay file ever mounted to sidecars.
    relay_copy=base/"relay.mjs";relay_copy.write_bytes(relay.read_bytes());os.chown(relay_copy,0,0);relay_copy.chmod(0o444)
    config=panel("setup").stdout.decode().splitlines()
    php_status=[line for line in config if line.startswith("BAPX_TLS_PASS max-php php 200 ") or line.startswith("PASS PHP anchor native docroot/reload,")]
    need(len(php_status)>=3 and php_status[-3:]==[
        "BAPX_TLS_PASS max-php php 200 /index.php",
        "BAPX_TLS_PASS max-php php 200 /",
        "PASS PHP anchor native docroot/reload, PHP 8.5 pool, tenant UID/group, www-data socket 0660, active service, strict index and root before Node startup"],
        "Missing native PHP anchor baseline before Node startup")
    for line in php_status[-3:]:print(line,flush=True)
    matches=[x[len("BAPX_PANEL_STATE "):] for x in config if x.startswith("BAPX_PANEL_STATE ")]
    need(len(matches)==1,"No native panel state receipt")
    sites=json.loads(matches[0]);need(set(sites)==set(NODE_KEYS)|set(ANCHORS),"Unexpected native site receipt")
    runner=None
    try:
        runner=Runner(base,sites,a,b,relay_copy);runner.all()
    finally:
        if runner:runner.cleanup()
        else:
            need(not docker("ps","-a","--filter",f"name={NS_PREFIX}","--format","{{.Names}}").stdout.strip(),
                 "Unexpected worker containers after setup failure")
        result=panel("cleanup");print(result.stdout.decode().strip(),flush=True)

if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--verify-image":
        verify_image_archive(Path(sys.argv[2]))
    else:
        main()
