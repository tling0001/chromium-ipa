#!/usr/bin/env python3
"""Automate Apple Ad Hoc provisioning and sign an iOS IPA using a Team API key."""
from __future__ import annotations
import base64, json, os, re, secrets, subprocess, sys, time
from pathlib import Path
from urllib.parse import quote, urlparse
import jwt, plistlib, requests
from nacl.public import PublicKey, SealedBox

API = "https://api.appstoreconnect.apple.com/v1"
P12_SECRET = "APPLE_AUTO_SIGNING_P12_BASE64"
PASS_SECRET = "APPLE_AUTO_SIGNING_P12_PASSWORD"
EVA = "com.apple.developer.kernel.extended-virtual-addressing"

def env(k, default=""): return os.environ.get(k, default).strip()
def run(*args, capture=False):
    p = subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE if capture else None, stderr=subprocess.PIPE if capture else None)
    return p.stdout if capture else ""

def token():
    kid, issuer, key = env("APPLE_API_KEY_ID"), env("APPLE_API_ISSUER_ID"), env("APPLE_API_KEY_P8").replace("\\n", "\n")
    if not all((kid, issuer, key)): raise RuntimeError("Missing APPLE_API_KEY_P8, APPLE_API_KEY_ID, or APPLE_API_ISSUER_ID.")
    now = int(time.time())
    return jwt.encode({"iss":issuer,"iat":now,"exp":now+900,"aud":"appstoreconnect-v1"}, key, algorithm="ES256", headers={"kid":kid,"typ":"JWT"})

class Apple:
    def __init__(self):
        self.s=requests.Session()
        self.s.headers.update({"Authorization":"Bearer "+token(),"Accept":"application/json","Content-Type":"application/json"})
    def req(self, method, path, **kw):
        url=path if path.startswith("https://") else API+path
        u=urlparse(url)
        if u.scheme!="https" or u.netloc!="api.appstoreconnect.apple.com": raise RuntimeError("Unexpected Apple API URL: "+url)
        r=self.s.request(method,url,timeout=60,**kw)
        if not r.ok:
            try: detail=json.dumps(r.json().get("errors",r.json()),indent=2)
            except Exception: detail=r.text[:2500]
            raise RuntimeError(f"Apple API {method} returned HTTP {r.status_code}: {detail}")
        return {} if r.status_code==204 else r.json()
    def pages(self,path):
        out=[]; url=API+path
        while url:
            x=self.req("GET",url); out+=x.get("data",[]); url=x.get("links",{}).get("next")
        return out
    def devices(self): return self.pages("/devices?filter[platform]=IOS&limit=200&fields[devices]=name,platform,udid,status")
    def appid(self,bid):
        for x in self.pages("/bundleIds?filter[identifier]="+quote(bid,safe="")+"&filter[platform]=IOS&limit=200"):
            if x.get("attributes",{}).get("identifier")==bid: return x["id"]
        # App ID display names are stricter than bundle identifiers: Apple
        # accepts only ASCII letters, digits, and spaces (no dots/underscores).
        display_name=re.sub(r"[^A-Za-z0-9 ]+", " ", "Chromium "+bid)
        display_name=" ".join(display_name.split())[:100] or "Chromium iOS"
        x=self.req("POST","/bundleIds",json={"data":{"type":"bundleIds","attributes":{"identifier":bid,"name":display_name,"platform":"IOS"}}})
        print("Created App ID:",bid); return x["data"]["id"]
    def ensure_capability(self,bundle_id_id,capability):
        # Apple does not allow the generic collection `limit` parameter on this relationship endpoint.
        current=self.pages(f"/bundleIds/{bundle_id_id}/bundleIdCapabilities")
        if any(x.get("attributes",{}).get("capabilityType")==capability for x in current):
            print(f"Capability already enabled: {capability}")
            return
        self.req("POST","/bundleIdCapabilities",json={"data":{"type":"bundleIdCapabilities","attributes":{"capabilityType":capability},"relationships":{"bundleId":{"data":{"type":"bundleIds","id":bundle_id_id}}}}})
        print(f"Enabled capability: {capability}")
    def certs(self):
        # Do not request/require the undocumented "activated" field: the
        # Certificates API may omit it even for a valid current certificate.
        return self.pages("/certificates?filter[certificateType]=IOS_DISTRIBUTION&limit=200&fields[certificates]=certificateType,serialNumber,expirationDate")
    def create_cert(self,work):
        key=work/"dist.key"; csr=work/"dist.csr"
        run("openssl","genrsa","-out",str(key),"2048")
        run("openssl","req","-new","-key",str(key),"-out",str(csr),"-subj","/CN=Chromium iOS Ad Hoc Distribution")
        x=self.req("POST","/certificates",json={"data":{"type":"certificates","attributes":{"certificateType":"IOS_DISTRIBUTION","csrContent":csr.read_text()}}})["data"]
        der=work/"dist.cer"; der.write_bytes(base64.b64decode(x["attributes"]["certificateContent"]))
        cert=work/"dist.pem"; run("openssl","x509","-inform","DER","-in",str(der),"-out",str(cert))
        password=secrets.token_urlsafe(30); p12=work/"distribution.p12"
        run("openssl","pkcs12","-export","-inkey",str(key),"-in",str(cert),"-out",str(p12),"-passout","pass:"+password,"-name","Chromium iOS Ad Hoc")
        print("Created IOS_DISTRIBUTION certificate:",x["attributes"].get("serialNumber",""))
        return p12,password
    def profile(self,name,bid_id,cert_id,device_ids,path,profile_type):
        # Replace only an existing profile with this exact generated name
        # and App ID. This avoids Apple's HTTP 409 duplicate-name response
        # while ensuring the replacement includes the current cert/devices.
        for existing in self.pages(f"/profiles?filter[profileType]={profile_type}&limit=200"):
            if existing.get("attributes",{}).get("name") != name[:100]:
                continue
            pid=existing["id"]
            detail=self.req("GET",f"/profiles/{pid}?include=bundleId")
            rel=detail.get("data",{}).get("relationships",{}).get("bundleId",{}).get("data",{})
            if rel.get("id") != bid_id:
                continue
            print(f"Deleting duplicate {profile_type} profile {pid} for {name}; it will be regenerated.")
            self.req("DELETE",f"/profiles/{pid}")
        relationships={
            "bundleId":{"data":{"type":"bundleIds","id":bid_id}},
            "certificates":{"data":[{"type":"certificates","id":cert_id}]}}
        if device_ids:
            relationships["devices"]={"data":[{"type":"devices","id":d} for d in device_ids]}
        body={"data":{"type":"profiles","attributes":{"name":name[:100],"profileType":profile_type},"relationships":relationships}}
        x=self.req("POST","/profiles",json=body)["data"]
        path.write_bytes(base64.b64decode(x["attributes"]["profileContent"]))
        return x

def gh_secret(name,value):
    token=env("GH_SECRETS_TOKEN"); repo=env("GITHUB_REPOSITORY")
    if not token or not repo: raise RuntimeError("GH_SECRETS_TOKEN/repository missing; create a fine-grained token with repository Secrets: write permission to persist the signing identity.")
    s=requests.Session(); s.headers.update({"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"})
    base=f"https://api.github.com/repos/{repo}/actions/secrets"
    r=s.get(base+"/public-key",timeout=30)
    if not r.ok: raise RuntimeError(f"Cannot get GitHub Actions secret public key: {r.status_code} {r.text[:800]}")
    k=r.json(); enc=base64.b64encode(SealedBox(PublicKey(base64.b64decode(k["key"]))).encrypt(value.encode())).decode()
    r=s.put(base+"/"+name,json={"encrypted_value":enc,"key_id":k["key_id"]},timeout=30)
    if not r.ok: raise RuntimeError(f"Cannot persist {name}: {r.status_code} {r.text[:1000]}")
    print("Saved encrypted repository secret:",name)

def cert_serial(p12,password,work):
    pem=work/"stored-cert.pem"
    run("openssl","pkcs12","-in",str(p12),"-clcerts","-nokeys","-passin","pass:"+password,"-out",str(pem))
    return run("openssl","x509","-in",str(pem),"-noout","-serial",capture=True).strip().split("=",1)[-1].lstrip("0").upper() or "0"

def signing_cert(apple,work,p12_secret=P12_SECRET,pass_secret=PASS_SECRET):
    b64,pw=env(p12_secret),env(pass_secret)
    if bool(b64)!=bool(pw): raise RuntimeError("Both auto signing P12 secrets must exist together.")
    if b64:
        p12=work/"saved.p12"; p12.write_bytes(base64.b64decode(b64))
        run("openssl","pkcs12","-in",str(p12),"-passin","pass:"+pw,"-noout")
        serial=cert_serial(p12,pw,work)
        for c in apple.certs():
            a=c.get("attributes",{}); s=(a.get("serialNumber") or "").replace(":","").lstrip("0").upper() or "0"
            # Missing "activated" is not evidence of revocation. Only reject
            # an explicit false value; Apple exposes expiration separately.
            if s==serial and a.get("activated") is not False:
                print("Reusing saved Apple distribution certificate:", c["id"])
                return p12,pw,c["id"]
        print("Saved certificate was not found in Apple's current certificate list; checking before requesting another.")
    p12,pw=apple.create_cert(work); serial=cert_serial(p12,pw,work); found=None
    for c in apple.certs():
        a=c.get("attributes",{}); s=(a.get("serialNumber") or "").replace(":","").lstrip("0").upper() or "0"
        if s==serial: found=c; break
    if not found:
        raise RuntimeError("New Apple certificate was created but is not yet visible in the API. Retry signing; the saved P12 will be reused once Apple lists it.")
    gh_secret(p12_secret,base64.b64encode(p12.read_bytes()).decode())
    gh_secret(pass_secret,pw)
    return p12,pw,found["id"]

def bid(bundle):
    x=plistlib.loads((bundle/"Info.plist").read_bytes()).get("CFBundleIdentifier")
    if not x: raise RuntimeError("Missing CFBundleIdentifier: "+str(bundle))
    return x

def rewrite_bundle_ids(root,bundles,custom_bundle_id):
    """Rewrite the main app ID and preserve each embedded bundle's suffix."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+",custom_bundle_id):
        raise RuntimeError("Custom main bundle ID must be a valid reverse-DNS identifier.")
    original_root=bid(root)
    seen=set()
    rewritten={}
    for bundle in bundles:
        original=bid(bundle)
        if original==original_root:
            updated=custom_bundle_id
        elif original.startswith(original_root+"."):
            updated=custom_bundle_id+original[len(original_root):]
        else:
            raise RuntimeError(
                f"Embedded bundle ID {original!r} is not under the main app ID "
                f"{original_root!r}; cannot safely apply custom ID {custom_bundle_id!r}."
            )
        if updated in seen:
            raise RuntimeError("Custom bundle ID mapping produced duplicate identifier: "+updated)
        seen.add(updated)
        info_path=bundle/"Info.plist"
        metadata=plistlib.loads(info_path.read_bytes())
        metadata["CFBundleIdentifier"]=updated
        info_path.write_bytes(plistlib.dumps(metadata,fmt=plistlib.FMT_XML,sort_keys=True))
        rewritten[original]=updated
        print(f"Rewrote bundle ID: {original} -> {updated}")
    return rewritten

def profile_plist(path,work):
    raw=run("security","cms","-D","-i",str(path),capture=True)
    return plistlib.loads(raw.encode())

def sign_bundle(bundle,profile,identity,work):
    data=profile_plist(profile,work); allowed=data.get("Entitlements",{})
    identifier=bid(bundle); appid=allowed.get("application-identifier","")
    prefix=appid.split(".",1)[0]
    if not prefix: raise RuntimeError("Profile has no application-identifier for "+identifier)
    ent=dict(allowed); ent["application-identifier"]=prefix+"."+identifier
    if "com.apple.developer.team-identifier" in ent: ent["com.apple.developer.team-identifier"]=prefix
    if "keychain-access-groups" in ent:
        ent["keychain-access-groups"]=[x.replace("$(AppIdentifierPrefix)",prefix+".") for x in ent["keychain-access-groups"]]
    if allowed.get(EVA) is not True:
        print(f"::warning::Profile for {identifier} does not authorize {EVA}; signature will be valid only for allowed entitlements and the known startup crash may remain.")
    groups=allowed.get("com.apple.security.application-groups",[])
    group_prefix=env("CHROMIUM_APP_GROUP_PREFIX","com.tling0001").rstrip(".")
    expected={f"group.{group_prefix}.chrome",f"group.{group_prefix}.common"}
    if not expected.issubset(set(groups)):
        missing=", ".join(sorted(expected-set(groups)))
        print(f"::warning::Profile for {identifier} is missing Chromium App Groups: {missing}. APP_GROUPS is enabled, but the group containers must be registered and assigned to this App ID in the Apple Developer portal.")
    (bundle/"embedded.mobileprovision").write_bytes(profile.read_bytes())
    ep=work/(re.sub(r"[^A-Za-z0-9_.-]","_",identifier)+".plist")
    ep.write_bytes(plistlib.dumps(ent,fmt=plistlib.FMT_XML,sort_keys=True))
    run("codesign","--force","--sign",identity,"--timestamp=none","--entitlements",str(ep),str(bundle))
    run("codesign","--verify","--strict","--verbose=2",str(bundle))

def main():
    if len(sys.argv) not in (3,4): raise SystemExit("usage: apple_sign_ipa.py INPUT.ipa OUTPUT.ipa [CUSTOM_MAIN_BUNDLE_ID]")
    source,out=Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve()
    mode=env("APPLE_SIGNING_MODE","adhoc").lower()
    if mode not in ("adhoc","appstore"):
        raise RuntimeError("APPLE_SIGNING_MODE must be 'adhoc' or 'appstore'.")
    if not source.is_file(): raise RuntimeError("Input IPA does not exist: "+str(source))
    work=Path("apple-signing-work").resolve(); work.mkdir(parents=True,exist_ok=True)
    apple=Apple()
    enabled=[]
    if mode=="adhoc":
        devices=apple.devices()
        enabled=[d for d in devices if d.get("attributes",{}).get("status")=="ENABLED"]
        if not enabled: raise RuntimeError("No ENABLED iOS devices registered with this Apple team.")
        if len(enabled)>100: raise RuntimeError(f"Found {len(enabled)} enabled iOS devices; Ad Hoc profiles support at most 100.")
        print(f"Including all {len(enabled)} enabled registered iOS devices; no UDID input is needed.")
    unpack=work/"unpacked"; unpack.mkdir(exist_ok=True)
    run("ditto","-x","-k",str(source),str(unpack))
    payload=unpack/"Payload"; roots=list(payload.glob("*.app"))
    if len(roots)!=1: raise RuntimeError(f"Expected one Payload/*.app, found {len(roots)}.")
    root=roots[0]
    bundles=[p for p in root.rglob("*") if p.is_dir() and p.suffix in (".app",".appex")]+[root]
    bundles=sorted(set(bundles),key=lambda p:len(p.parts),reverse=True)

    # An optional custom main bundle ID is applied consistently to the main
    # app and every embedded app/extension before Apple App IDs and profiles
    # are created. Child identifiers retain their original suffixes.
    custom_bundle_id=sys.argv[3].strip() if len(sys.argv)==4 else ""
    group_namespace=custom_bundle_id or bid(root)
    for known_suffix in (".chrome.ios.dev",".chrome.ios.herebedragons"):
        if group_namespace.endswith(known_suffix):
            group_namespace=group_namespace[:-len(known_suffix)]
            break
    os.environ["CHROMIUM_APP_GROUP_PREFIX"]=group_namespace
    if custom_bundle_id:
        if not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+",custom_bundle_id):
            raise RuntimeError("Custom main bundle ID must be a valid reverse-DNS identifier.")
        rewrite_bundle_ids(root,bundles,custom_bundle_id)

    # Provisioning starts only after the IPA's IDs pass the ownership check.
    if mode=="appstore":
        p12_secret="APPLE_AUTO_APPSTORE_SIGNING_P12_BASE64"
        pass_secret="APPLE_AUTO_APPSTORE_SIGNING_P12_PASSWORD"
        profile_type="IOS_APP_STORE"
        profile_name="Chromium App Store "
    else:
        p12_secret=P12_SECRET
        pass_secret=PASS_SECRET
        profile_type="IOS_APP_ADHOC"
        profile_name="Chromium Ad Hoc "
    p12,pw,cert_id=signing_cert(apple,work,p12_secret,pass_secret)

    # Import only after signing_cert has returned a real P12 and password.
    # Keep keychain creation after IPA ownership validation as well, so a
    # rejected upstream IPA never leaves an unnecessary signing identity.
    keychain=Path(env("RUNNER_TEMP","/tmp"))/"chromium-auto-sign.keychain-db"
    kp=secrets.token_urlsafe(24)
    run("security","create-keychain","-p",kp,str(keychain))
    run("security","set-keychain-settings","-lut","21600",str(keychain))
    run("security","unlock-keychain","-p",kp,str(keychain))
    # Re-export the stored identity using legacy PKCS#12 PBE algorithms.
    # OpenSSL can validate newer PBES2 files that macOS security import rejects
    # with "MAC verification failed"; legacy export is interoperable with Keychain.
    normalized=work/"keychain-compatible.p12"
    decoded=work/"keychain-compatible.pem"
    run("openssl","pkcs12","-in",str(p12),"-nodes","-passin","pass:"+pw,"-out",str(decoded))
    run("openssl","pkcs12","-export","-in",str(decoded),"-out",str(normalized),
        "-passout","pass:"+pw,"-legacy")
    run("security","import",str(normalized),"-k",str(keychain),"-P",pw,"-T","/usr/bin/codesign","-T","/usr/bin/security")
    decoded.unlink(missing_ok=True)
    run("security","set-key-partition-list","-S","apple-tool:,apple:","-s","-k",kp,str(keychain))
    run("security","list-keychains","-d","user","-s",str(keychain))
    ident=run("security","find-identity","-v","-p","codesigning",str(keychain),capture=True)
    m=re.search(r"([0-9A-F]{40})",ident)
    if not m: raise RuntimeError("Imported P12 is not a valid Apple code-signing identity.")
    identity=m.group(1)

    profile_dir=work/"profiles"; profile_dir.mkdir(exist_ok=True)
    for bundle in bundles:
        identifier=bid(bundle); app_id=apple.appid(identifier)
        apple.ensure_capability(app_id,"APP_GROUPS")
        if bundle == root or identifier.endswith(".CredentialProviderExtension"):
            apple.ensure_capability(app_id,"AUTOFILL_CREDENTIAL_PROVIDER")
        filename=re.sub(r"[^A-Za-z0-9_.-]","_",identifier)+".mobileprovision"
        profile=profile_dir/filename
        data=apple.profile(profile_name+identifier,app_id,cert_id,[d["id"] for d in enabled],profile,profile_type)
        print(f"Created {mode.upper()} profile for {identifier} ({data.get('id')}).")
    # Sign nested Mach-O code before extensions and the main application.
    code=[]
    for p in root.rglob("*"):
        if (p.is_dir() and p.suffix==".framework") or (p.is_file() and p.suffix==".dylib"): code.append(p)
    for p in sorted(code,key=lambda x:len(x.parts),reverse=True):
        run("codesign","--force","--sign",identity,"--timestamp=none",str(p))
    for bundle in bundles:
        profile=profile_dir/(re.sub(r"[^A-Za-z0-9_.-]","_",bid(bundle))+".mobileprovision")
        sign_bundle(bundle,profile,identity,work)
    run("codesign","--verify","--deep","--strict","--verbose=2",str(root))
    out.parent.mkdir(parents=True,exist_ok=True)
    if out.exists(): out.unlink()
    run("ditto","-c","-k","--sequesterRsrc","--keepParent",str(payload),str(out))
    print(run("shasum","-a","256",str(out),capture=True).strip())
    if mode=="appstore":
        print(f"App Store IPA signed. {len(bundles)} app/extension bundle(s).")
    else:
        print(f"Ad Hoc IPA signed. {len(bundles)} app/extension bundle(s), {len(enabled)} registered enabled devices.")
    group_prefix=env("CHROMIUM_APP_GROUP_PREFIX","com.tling0001")
    print(f"If App Group warnings appeared, register group.{group_prefix}.chrome and group.{group_prefix}.common in Certificates, Identifiers & Profiles, then assign both groups to every Chromium app/extension App ID before relying on cross-extension sharing.")

if __name__=="__main__":
    try: main()
    except subprocess.CalledProcessError as e:
        print(f"::error::Signing command failed: {e}",file=sys.stderr); raise
    except Exception as e:
        print(f"::error::{e}",file=sys.stderr); raise
