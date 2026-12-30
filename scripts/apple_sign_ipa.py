#!/usr/bin/env python3
"""Automate Apple provisioning and signing for iOS IPAs using a Team API key."""
from __future__ import annotations
import base64, hashlib, json, os, re, secrets, subprocess, sys, time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlparse
import jwt, plistlib, requests
from nacl.public import PublicKey, SealedBox

API = "https://api.appstoreconnect.apple.com/v1"
P12_SECRET = "APPLE_AUTO_SIGNING_P12_BASE64"
PASS_SECRET = "APPLE_AUTO_SIGNING_P12_PASSWORD"
DEV_P12_SECRET = "APPLE_AUTO_SIGNING_DEV_P12_BASE64"
DEV_PASS_SECRET = "APPLE_AUTO_SIGNING_DEV_P12_PASSWORD"
EVA = "com.apple.developer.kernel.extended-virtual-addressing"
# Only capabilities explicitly represented by Apple's public App Store Connect API
# are auto-enabled. Entitlements outside this map may be managed/approval-only.
ENTITLEMENT_CAPABILITIES = {
    "aps-environment": "PUSH_NOTIFICATIONS",
    "com.apple.developer.associated-domains": "ASSOCIATED_DOMAINS",
    "com.apple.security.application-groups": "APP_GROUPS",
    "com.apple.developer.healthkit": "HEALTHKIT",
    "com.apple.developer.default-data-protection": "DATA_PROTECTION",
    "com.apple.developer.game-center": "GAME_CENTER",
    "com.apple.developer.pass-type-identifiers": "WALLET",
    "com.apple.external-accessory.wireless-configuration": "WIRELESS_ACCESSORY_CONFIGURATION",
    "com.apple.developer.networking.vpn.api": "PERSONAL_VPN",
    "com.apple.developer.networking.HotspotConfiguration": "HOT_SPOT",
    "com.apple.developer.networking.wifi-info": "ACCESS_WIFI_INFORMATION",
    "com.apple.developer.networking.custom-protocol": "NETWORK_CUSTOM_PROTOCOL",
    "inter-app-audio": "INTER_APP_AUDIO",
    "com.apple.developer.homekit": "HOMEKIT",
    "com.apple.developer.siri": "SIRIKIT",
    "com.apple.developer.classkit-environment": "CLASSKIT",
    "com.apple.developer.networking.networkextension": "NETWORK_EXTENSIONS",
    "com.apple.developer.networking.multipath": "MULTIPATH",
    "com.apple.developer.nfc.readersession.formats": "NFC_TAG_READING",
    "com.apple.developer.applesignin": "APPLE_ID_AUTH",
    "com.apple.developer.icloud-container-identifiers": "ICLOUD",
    "com.apple.developer.ubiquity-container-identifiers": "ICLOUD",
    "com.apple.developer.in-app-payments": "APPLE_PAY",
    "com.apple.developer.authentication-services.autofill-credential-provider": "AUTOFILL_CREDENTIAL_PROVIDER",
}

def env(k, default=""): return os.environ.get(k, default).strip()
def run(*args, capture=False):
    # macOS command-line tools such as `file` may emit localized filenames
    # using the runner's locale encoding rather than UTF-8. Keep text output
    # readable without letting an undecodable byte abort IPA inspection.
    p = subprocess.run(
        args,
        check=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )
    return p.stdout if capture else ""

def token():
    kid, issuer, key = env("APPLE_API_KEY_ID"), env("APPLE_API_ISSUER_ID"), env("APPLE_API_KEY_P8").replace("\\n", "\n")
    if not all((kid, issuer, key)): raise RuntimeError("Missing APPLE_API_KEY_P8, APPLE_API_KEY_ID, or APPLE_API_ISSUER_ID.")
    now = int(time.time())
    return jwt.encode({"iss":issuer,"iat":now,"exp":now+900,"aud":"appstoreconnect-v1"}, key, algorithm="ES256", headers={"kid":kid,"typ":"JWT"})

def is_managed_capability_request_error(error):
    """Identify Apple API responses that mean a capability needs a request/approval."""
    detail=str(error)
    lowered=detail.lower()
    # App Store Connect commonly reports authorization/managed-capability
    # failures as 403. Also recognize explicit request/approval language in
    # other response codes, without swallowing unrelated API failures.
    if "http 403" in lowered:
        return True
    return any(marker in lowered for marker in (
        "managed capability",
        "capability request",
        "requires a request",
        "requires request",
        "requires approval",
        "request access",
        "approval required",
        "not eligible to enable",
        "must be requested",
    ))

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
    def devices(self):
        # Fetch registered iOS and Mac devices separately. Some accounts have
        # Macs registered for development; include those where Apple allows
        # them to participate in the selected iOS profile.
        out=[]
        for platform in ("IOS","MAC_OS"):
            out.extend(self.pages(f"/devices?filter[platform]={platform}&limit=200&fields[devices]=name,platform,udid,status"))
        return out
    def appid(self,bid,display_name):
        # Apple App ID names are stricter than bundle identifiers: use the
        # app/extension's own display name, not the source project name.
        display_name=sanitize_app_id_name(display_name,bid)
        for x in self.pages("/bundleIds?filter[identifier]="+quote(bid,safe="")+"&filter[platform]=IOS&limit=200"):
            if x.get("attributes",{}).get("identifier")==bid:
                current_name=x.get("attributes",{}).get("name","")
                if current_name != display_name:
                    self.req("PATCH",f"/bundleIds/{x['id']}",json={"data":{"type":"bundleIds","id":x["id"],"attributes":{"name":display_name}}})
                    print(f"Renamed App ID: {bid} ({current_name!r} -> {display_name!r})")
                return x["id"]
        x=self.req("POST","/bundleIds",json={"data":{"type":"bundleIds","attributes":{"identifier":bid,"name":display_name,"platform":"IOS"}}})
        print(f"Created App ID: {bid} (name: {display_name})"); return x["data"]["id"]
    def ensure_capability(self,bundle_id_id,capability,identifier):
        # Apple-managed capabilities must be requested by the Account Holder
        # in the Developer portal before they can be enabled. The API reports
        # these as forbidden; skip them so unrelated signing work can continue.
        current=self.pages(f"/bundleIds/{bundle_id_id}/bundleIdCapabilities")
        existing=next((x for x in current if x.get("attributes",{}).get("capabilityType")==capability),None)
        if existing:
            # Apple requires an explicit CloudKit compatibility version. Older
            # registrations (or manually enabled iCloud capabilities) can
            # exist with null settings, so repair them instead of treating the
            # capability as fully configured.
            if capability=="ICLOUD":
                settings=existing.get("attributes",{}).get("settings") or []
                configured=any(
                    setting.get("key")=="ICLOUD_VERSION"
                    and any(option.get("key")=="XCODE_6" and option.get("enabled",True) for option in setting.get("options",[]))
                    for setting in settings
                )
                if not configured:
                    merged=[setting for setting in settings if setting.get("key")!="ICLOUD_VERSION"]
                    merged.append({"key":"ICLOUD_VERSION","options":[{"key":"XCODE_6","enabled":True}]})
                    self.req("PATCH",f"/bundleIdCapabilities/{existing['id']}",json={"data":{
                        "type":"bundleIdCapabilities","id":existing["id"],
                        "attributes":{"settings":merged},
                    }})
                    print(f"Configured iCloud capability: {identifier} (XCODE_6 compatibility)")
            print(f"Capability already enabled: {capability}")
            return True
        # Sign in with Apple cannot be enabled without choosing its App ID
        # grouping configuration. For a newly enabled standalone app, make it
        # a primary App ID (the default Xcode/Developer portal configuration).
        # Apple rejects a bare APPLE_ID_AUTH capability request with HTTP 409.
        attributes={"capabilityType":capability}
        if capability=="APPLE_ID_AUTH":
            attributes["settings"]=[{
                "key":"APPLE_ID_AUTH_APP_CONSENT",
                "options":[{"key":"PRIMARY_APP_CONSENT"}],
            }]
        elif capability=="ICLOUD":
            # CloudKitVersion cannot be null when enabling iCloud. XCODE_6
            # is Apple's supported modern compatibility setting.
            attributes["settings"]=[{
                "key":"ICLOUD_VERSION",
                "options":[{"key":"XCODE_6","enabled":True}],
            }]
        try:
            self.req("POST","/bundleIdCapabilities",json={"data":{"type":"bundleIdCapabilities","attributes":attributes,"relationships":{"bundleId":{"data":{"type":"bundleIds","id":bundle_id_id}}}}})
        except RuntimeError as error:
            detail=str(error)
            if is_managed_capability_request_error(error):
                print(f"::warning::Skipping {capability} for {identifier}: this capability requires an Apple capability request/approval and cannot be enabled automatically ({detail}). The corresponding source entitlement will be omitted from the signed app. Signing will continue; the feature may remain unavailable until the Account Holder obtains approval, enables the capability, and reruns signing.")
                return False
            raise
        print(f"Enabled capability: {capability}")
        return True
    def certs(self,certificate_type):
        # Avoid a fields projection here: Apple may omit serialNumber in the
        # projected response on some accounts/API versions, preventing the
        # saved P12 from being matched and triggering an unnecessary create.
        records=self.pages(f"/certificates?filter[certificateType]={certificate_type}&limit=200")
        return records
    def create_cert(self,work,certificate_type):
        key=work/"signing.key"; csr=work/"signing.csr"
        run("openssl","genrsa","-out",str(key),"2048")
        label="Development" if certificate_type=="IOS_DEVELOPMENT" else ("App Store Distribution" if certificate_type=="IOS_DISTRIBUTION" else "Ad Hoc Distribution")
        run("openssl","req","-new","-key",str(key),"-out",str(csr),"-subj",f"/CN=Chromium iOS {label}")
        x=self.req("POST","/certificates",json={"data":{"type":"certificates","attributes":{"certificateType":certificate_type,"csrContent":csr.read_text()}}})["data"]
        der=work/"dist.cer"; der.write_bytes(base64.b64decode(x["attributes"]["certificateContent"]))
        cert=work/"dist.pem"; run("openssl","x509","-inform","DER","-in",str(der),"-out",str(cert))
        password=secrets.token_urlsafe(30); p12=work/"signing.p12"
        # Portably export PKCS12: LibreSSL may reject OpenSSL's -legacy option.
        args=("openssl","pkcs12","-export","-inkey",str(key),"-in",str(cert),"-out",str(p12),"-passout","pass:"+password,"-name",f"Chromium iOS {label}")
        try:
            run("openssl","pkcs12","-export","-legacy",*args[3:])
        except subprocess.CalledProcessError:
            run(*args)
        print(f"Created {certificate_type} certificate:",x["attributes"].get("serialNumber",""))
        return p12,password
    def profile(self,name,bid_id,cert_id,device_ids,path,profile_type,required_entitlements=()):
        # App Store Connect profile names are not reliably unique across App IDs.
        # Include the bundle identifier so two apps called (for example) Gboard
        # cannot collide on the shared "Gboard Development" name.
        scope=bid_id if len(bid_id)<=80 else bid_id[:65]+"-"+hashlib.sha256(bid_id.encode()).hexdigest()[:10]
        name=name[:max(1,97-len(scope))].rstrip()+" ["+scope+"]"
        profiles=[
            p for p in self.pages(f"/profiles?filter[profileType]={profile_type}&limit=200")
            if p.get("attributes",{}).get("name")==name
        ]
        details=[]
        for listed in profiles:
            detail=self.req("GET",f"/profiles/{listed['id']}?include=bundleId,certificates,devices")
            data=detail.get("data",{})
            rel=data.get("relationships",{})
            if rel.get("bundleId",{}).get("data",{}).get("id")!=bid_id:
                continue
            attrs=data.get("attributes",{})
            details.append((attrs.get("createdDate") or "",data))
        # Newest first. Reuse the newest active profile only when it already
        # contains the requested signing certificate and exact device set.
        details.sort(key=lambda item:item[0],reverse=True)
        expected_devices=set(device_ids)
        now=datetime.now(timezone.utc)
        for _,data in details:
            attrs=data.get("attributes",{})
            rel=data.get("relationships",{})
            certs={x.get("id") for x in rel.get("certificates",{}).get("data",[])}
            devices={x.get("id") for x in rel.get("devices",{}).get("data",[])}
            expires=attrs.get("expirationDate")
            try:
                expiry=datetime.fromisoformat(expires.replace("Z","+00:00")) if expires else None
            except (TypeError,ValueError):
                expiry=None
            profile_content=attrs.get("profileContent")
            try:
                profile_entitlements=plistlib.loads(base64.b64decode(profile_content)).get("Entitlements",{}) if profile_content else {}
            except Exception:
                profile_entitlements={}
            required_profile_keys=set(required_entitlements)
            if (attrs.get("profileState")=="ACTIVE" and expiry and expiry>now
                    and cert_id in certs and (profile_type=="IOS_APP_STORE" or devices==expected_devices)
                    and profile_content
                    and required_profile_keys.issubset(profile_entitlements)):
                print(f"Reusing newest active {profile_type} profile {data['id']} for {bid_id} ({name}).")
                path.write_bytes(base64.b64decode(profile_content))
                return data
            if required_profile_keys and not required_profile_keys.issubset(profile_entitlements):
                missing=", ".join(sorted(required_profile_keys-set(profile_entitlements)))
                print(f"Existing profile {data['id']} is stale for current enabled capabilities (missing: {missing}); regenerating.")
        # Stale profiles for this exact App ID/name are removed before
        # regeneration. Profiles belonging to other App IDs are never touched.
        for _,data in details:
            pid=data["id"]
            print(f"Deleting stale {profile_type} profile {pid} for {bid_id}; it will be regenerated.")
            self.req("DELETE",f"/profiles/{pid}")
        relationships={"bundleId":{"data":{"type":"bundleIds","id":bid_id}},"certificates":{"data":[{"type":"certificates","id":cert_id}]}}
        if profile_type!="IOS_APP_STORE":
            relationships["devices"]={"data":[{"type":"devices","id":d} for d in device_ids]}
        body={"data":{"type":"profiles","attributes":{"name":name,"profileType":profile_type},"relationships":relationships}}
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

def normalize_serial(value):
    value=re.sub(r"[^0-9A-Fa-f]","",str(value or "")).upper()
    return value.lstrip("0") or "0"

def cert_serial(p12,password,work):
    pem=work/"stored-cert.pem"
    run("openssl","pkcs12","-legacy","-in",str(p12),"-clcerts","-nokeys","-passin","pass:"+password,"-out",str(pem))
    return normalize_serial(run("openssl","x509","-in",str(pem),"-noout","-serial",capture=True).strip().split("=",1)[-1])

def signing_cert(apple,work,certificate_type,mode):
    secret_map={"development": (DEV_P12_SECRET,DEV_PASS_SECRET), "adhoc": ("APPLE_AUTO_ADHOC_SIGNING_P12_BASE64","APPLE_AUTO_ADHOC_SIGNING_P12_PASSWORD"), "appstore": ("APPLE_AUTO_APPSTORE_SIGNING_P12_BASE64","APPLE_AUTO_APPSTORE_SIGNING_P12_PASSWORD")}
    if mode not in secret_map: raise RuntimeError("Unsupported signing mode: "+mode)
    p12_secret,pass_secret=secret_map[mode]
    b64,pw=env(p12_secret),env(pass_secret)
    # Compatibility migration: if the newly dedicated distribution secrets
    # are not yet populated, reuse the previous generic distribution pair.
    legacy_pair=(P12_SECRET,PASS_SECRET)
    if mode in ("adhoc","appstore") and not b64 and not pw:
        legacy_b64,legacy_pw=env(P12_SECRET),env(PASS_SECRET)
        if legacy_b64 and legacy_pw:
            print("Using legacy distribution identity as a migration source for "+mode+" signing.")
            b64,pw=legacy_b64,legacy_pw
    if bool(b64)!=bool(pw): raise RuntimeError(f"Both {p12_secret} and {pass_secret} secrets must exist together.")
    if b64:
        p12=work/"saved.p12"; p12.write_bytes(base64.b64decode(b64))
        run("openssl","pkcs12","-legacy","-in",str(p12),"-passin","pass:"+pw,"-noout")
        serial=cert_serial(p12,pw,work)
        for c in apple.certs(certificate_type):
            a=c.get("attributes",{}); s=normalize_serial(a.get("serialNumber"))
            # Missing "activated" is not evidence of revocation. Only reject
            # an explicit false value; Apple exposes expiration separately.
            if s==serial and a.get("activated") is not False:
                print(f"Reusing saved Apple {certificate_type} certificate:", c["id"])
                if mode in ("adhoc","appstore"):
                    gh_secret(p12_secret,base64.b64encode(p12.read_bytes()).decode())
                    gh_secret(pass_secret,pw)
                    print("Persisted certificate under the dedicated "+mode+" secrets.")
                return p12,pw,c["id"]
        print("Saved certificate was not found in Apple's current certificate list; checking before requesting another.")
        # Never request another distribution certificate when Apple says one
        # already exists: this team may have hit its certificate limit. Fail
        # with a helpful diagnostic instead of a predictable HTTP 409.
        existing=apple.certs(certificate_type)
        if existing:
            serials=[normalize_serial(item.get("attributes",{}).get("serialNumber")) for item in existing]
            print("Apple currently lists "+str(len(existing))+" "+certificate_type+" certificate(s); serials: "+", ".join(serials))
            raise RuntimeError("Saved P12 does not match any currently listed Apple certificate. Apple already has certificates of this type, so automatic creation is blocked. Restore the matching P12/password secret or carefully rotate/revoke a certificate in the Apple Developer portal.")
    p12,pw=apple.create_cert(work,certificate_type); serial=cert_serial(p12,pw,work); found=None
    for c in apple.certs(certificate_type):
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

def normalized_root_bundle_id(identifier):
    """Keep the app's original bundle identifier unchanged."""
    return identifier

def wildcard_app_id_fallbacks(identifier):
    """Return Apple's progressively broader wildcard IDs for a bundle identifier."""
    parts=identifier.split(".")
    candidates=[]
    # First fallback: remove only the final component.
    if len(parts)>=3:
        candidates.append(".".join(parts[:-1])+".*")
    # Second fallback: retain only the first two components.
    if len(parts)>=3:
        candidates.append(".".join(parts[:2])+".*")
    return list(dict.fromkeys(candidate for candidate in candidates if candidate != identifier))

def appid_with_fallback(apple, identifier, display_name):
    """Register the original ID, then a .tling-only App ID, then wildcard IDs."""
    failures=[]
    candidates=[identifier,identifier+".tling",*wildcard_app_id_fallbacks(identifier)]
    for candidate in dict.fromkeys(candidates):
        try:
            app_id=apple.appid(candidate,display_name)
            if candidate==identifier:
                print(f"Using original App ID: {candidate}")
            elif candidate==identifier+".tling":
                print(f"::warning::Using registered App ID {candidate!r}; internal bundle ID remains {identifier!r}.")
            else:
                print(f"::warning::Using wildcard App ID {candidate!r} for internal bundle ID {identifier!r}.")
            return app_id,candidate
        except RuntimeError as error:
            failures.append((candidate,str(error)))
            print(f"::warning::Could not register App ID {candidate!r}: {error}")
    details="; ".join(f"{candidate}: {error}" for candidate,error in failures)
    raise RuntimeError(f"Could not register an original, .tling-suffixed, or wildcard App ID for {identifier!r}. Attempts: {details}")

def appid_for_embedded_bundle(apple, identifier, display_name, root_identifier, registered_root_id):
    """Register extensions beneath the main app's selected App ID namespace."""
    if not identifier.startswith(root_identifier + "."):
        raise RuntimeError(
            f"Embedded bundle ID {identifier!r} is not a child of main app ID {root_identifier!r}."
        )
    suffix = identifier[len(root_identifier):]
    if registered_root_id.endswith(".*"):
        candidates = wildcard_app_id_fallbacks(identifier)
    else:
        # If the main app needed the .tling fallback, place that component
        # immediately after the main app ID, before the extension suffix:
        # com.example.App.tling.ShareExtension (not ...ShareExtension.tling).
        candidates = [registered_root_id + suffix, *wildcard_app_id_fallbacks(identifier)]
    failures = []
    for candidate in dict.fromkeys(candidates):
        try:
            app_id = apple.appid(candidate, display_name)
            if candidate == registered_root_id + suffix:
                print(
                    f"Using embedded App ID {candidate!r} for internal bundle ID {identifier!r}."
                )
            else:
                print(
                    f"::warning::Using wildcard App ID {candidate!r} for embedded bundle ID {identifier!r}."
                )
            return app_id, candidate
        except RuntimeError as error:
            failures.append((candidate, str(error)))
            print(f"::warning::Could not register embedded App ID {candidate!r}: {error}")
    details = "; ".join(f"{candidate}: {error}" for candidate, error in failures)
    raise RuntimeError(
        f"Could not register embedded App ID for {identifier!r} under main App ID "
        f"{registered_root_id!r}. Attempts: {details}"
    )

def resolve_root_bundle_id(source_identifier, custom_identifier=""):
    """Preserve the source bundle ID unless an explicit custom ID was requested."""
    custom_identifier=custom_identifier.strip()
    if not custom_identifier:
        return normalized_root_bundle_id(source_identifier)
    parts=custom_identifier.split(".")
    if (len(parts)<2 or len(custom_identifier)>255
            or any(not re.fullmatch(r"[A-Za-z0-9-]{1,63}", part) for part in parts)
            or any(part.startswith("-") or part.endswith("-") for part in parts)):
        raise RuntimeError(
            f"Custom main bundle ID {custom_identifier!r} is invalid. "
            "Use a reverse-DNS identifier such as com.example.myapp."
        )
    if custom_identifier=="com.apple" or custom_identifier.startswith("com.apple."):
        raise RuntimeError("Custom main bundle IDs cannot use Apple's reserved com.apple namespace.")
    return custom_identifier

def is_macho(path):
    """Identify Mach-O code by its file type, not by its filename extension."""
    if path.is_symlink() or not path.is_file():
        return False
    description=run("file","-b",str(path),capture=True)
    return "Mach-O" in description

def has_valid_signature(path):
    """Return true only when an existing code signature passes strict verification."""
    result=subprocess.run(
        ["codesign","--verify","--strict",str(path)],
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True
    )
    return result.returncode == 0
def _load_entitlement_plist(raw):
    try:
        value=plistlib.loads(raw)
    except Exception:
        return None
    if isinstance(value,dict) and isinstance(value.get("Entitlements"),dict):
        value=value["Entitlements"]
    return value if isinstance(value,dict) else None

def read_source_entitlements(bundle):
    """Read entitlements from the IPA's existing signature or packaged build metadata."""
    command=subprocess.run(
        ["codesign","-d","--entitlements",":-","--xml",str(bundle)],
        stdout=subprocess.PIPE,stderr=subprocess.PIPE
    )
    for stream in (command.stdout,command.stderr):
        parsed=_load_entitlement_plist(stream)
        if parsed is not None:
            keys=", ".join(sorted(parsed))
            print(f"Read {len(parsed)} source entitlement(s) from signature: {bundle.name}: {keys}")
            return parsed
    candidates=[]
    for pattern in ("*.entitlements","*.xcent","archived-expanded-entitlements.xcent"):
        for path in bundle.rglob(pattern):
            if not path.is_file():
                continue
            # A parent .app must not consume an embedded extension's
            # entitlements; each executable bundle is inspected separately.
            nested_bundle=any(parent != bundle and parent.suffix in (".app",".appex") for parent in path.parents)
            if not nested_bundle:
                candidates.append(path)
    parsed_candidates=[]
    for path in sorted(set(candidates)):
        try:
            parsed=_load_entitlement_plist(path.read_bytes())
        except OSError:
            parsed=None
        if parsed is not None:
            parsed_candidates.append((path,parsed))
    if len(parsed_candidates)>1:
        first=parsed_candidates[0][1]
        if any(value != first for _,value in parsed_candidates[1:]):
            names=", ".join(str(path.relative_to(bundle)) for path,_ in parsed_candidates)
            raise RuntimeError(f"Conflicting packaged entitlement files in {bundle}: {names}")
    if parsed_candidates:
        path,parsed=parsed_candidates[0]
        keys=", ".join(sorted(parsed))
        print(f"Read {len(parsed)} source entitlement(s) from packaged metadata: {path.relative_to(bundle)}: {keys}")
        return parsed
    print(f"::notice::No source entitlements were present in {bundle.name}. This IPA does not carry enough metadata to infer its original Xcode entitlements; only capabilities already assigned to the App ID can appear in the generated profile.")
    return {}

def capabilities_for_entitlements(entitlements):
    return sorted({capability for key,capability in ENTITLEMENT_CAPABILITIES.items() if key in entitlements})

def chromium_bundle_requires_eva(is_chromium, bundle, root):
    """Only Chromium's host app and allocator-using child-process extensions need EVA.

    Ordinary product extensions (Intents, Share, widgets, credential provider,
    push notifications, etc.) are separate processes but do not host Chromium's
    PartitionAlloc child-process runtime.
    """
    chromium_process_extensions = {
        "content_process.appex",
        "gpu_process.appex",
        "network_process.appex",
    }
    return is_chromium and (
        bundle == root or bundle.name in chromium_process_extensions
    )

def required_source_entitlements(is_chromium, bundle, root, requested):
    """Add EVA only to Chromium executables that reserve PartitionAlloc space."""
    result=dict(requested)
    if chromium_bundle_requires_eva(is_chromium, bundle, root):
        result[EVA]=True
    return result

def display_name_for_bundle(bundle):
    """Return a human-facing App ID name from the bundle's own metadata."""
    info=plistlib.loads((bundle/"Info.plist").read_bytes())
    candidates=(info.get("CFBundleDisplayName"),info.get("CFBundleName"),info.get("CFBundleExecutable"))
    for candidate in candidates:
        if isinstance(candidate,str) and candidate.strip():
            return candidate.strip()
    return bid(bundle).rsplit(".",1)[-1]

def sanitize_app_id_name(display_name,identifier):
    fallback=identifier.rsplit(".",1)[-1]
    sanitized=re.sub(r"[^A-Za-z0-9 ]+", " ", display_name or fallback)
    return " ".join(sanitized.split())[:100] or fallback[:100]

def _profile_value_allows(allowed, requested):
    """Check the profile allowlist, including Apple's string wildcards."""
    if isinstance(requested,str):
        if not isinstance(allowed,str):
            return False
        if allowed == requested:
            return True
        return allowed.endswith("*") and requested.startswith(allowed[:-1])
    if isinstance(requested,bool) or requested is None or isinstance(requested,(int,float)):
        return type(allowed) is type(requested) and allowed == requested
    if isinstance(requested,list):
        if not isinstance(allowed,list):
            return False
        return all(any(_profile_value_allows(candidate,item) for candidate in allowed) for item in requested)
    if isinstance(requested,dict):
        if not isinstance(allowed,dict):
            return False
        return all(key in allowed and _profile_value_allows(allowed[key],value) for key,value in requested.items())
    return False

def _rewrite_entitlement_value(value, old_prefix, new_prefix):
    if isinstance(value,str):
        value=value.replace("$(AppIdentifierPrefix)",new_prefix+".")
        value=value.replace("$(TeamIdentifierPrefix)",new_prefix+".")
        if old_prefix and value.startswith(old_prefix+"."):
            value=new_prefix+value[len(old_prefix):]
        return value
    if isinstance(value,list):
        return [_rewrite_entitlement_value(item,old_prefix,new_prefix) for item in value]
    if isinstance(value,dict):
        return {key:_rewrite_entitlement_value(item,old_prefix,new_prefix) for key,item in value.items()}
    return value

def build_signing_entitlements(requested, allowed, identifier, team_id, expected_get_task_allow, skipped_entitlements=None, registered_app_id=None, app_groups_override=None):
    """Claim authorized source entitlements; omit capabilities Apple requires the team to request."""
    skipped_entitlements=skipped_entitlements or set()
    app_identifier=allowed.get("application-identifier","")
    prefix=app_identifier.split(".",1)[0]
    if not prefix:
        raise RuntimeError(f"Provisioning profile for {identifier} has no application-identifier.")
    source_app_id=requested.get("application-identifier","")
    source_prefix=source_app_id.split(".",1)[0] if isinstance(source_app_id,str) else ""
    if not source_prefix:
        source_team=requested.get("com.apple.developer.team-identifier","")
        source_prefix=source_team if isinstance(source_team,str) else ""
    result={}
    requested=dict(requested)
    if app_groups_override is not None:
        requested["com.apple.security.application-groups"]=list(app_groups_override)
        allowed_groups=allowed.get("com.apple.security.application-groups",[])
        missing=[group for group in app_groups_override if not isinstance(allowed_groups,list) or not any(_profile_value_allows(grant,group) for grant in allowed_groups)]
        if missing:
            raise RuntimeError(f"Provisioning profile for {identifier} does not authorize requested App Groups: {missing!r}. Register each group and associate it with this app/extension App ID in Certificates, Identifiers & Profiles, then rerun signing.")
    for key,value in requested.items():
        if key in ("application-identifier","com.apple.developer.team-identifier","get-task-allow"):
            continue
        if key in skipped_entitlements:
            print(f"::warning::Omitting {key} from {identifier}: Apple did not authorize its managed capability for this App ID. The related app feature may be unavailable until the Account Holder requests/receives approval and a new profile is generated.")
            continue
        normalized=_rewrite_entitlement_value(value,source_prefix,prefix)
        # APNs uses a signing-mode-specific environment; the generated profile
        # is authoritative for whether this is development or production.
        if key == "aps-environment" and isinstance(allowed.get(key),str):
            normalized=allowed[key]
        # URL schemes (for example sapphire://) belong in CFBundleURLTypes in
        # Info.plist, not in the Associated Domains entitlement. Keep only
        # Apple's supported web-domain service entries in this entitlement.
        if key == "com.apple.developer.associated-domains":
            source_domains=normalized if isinstance(normalized,list) else []
            valid_domains=[]
            invalid_domains=[]
            for domain in source_domains:
                if not isinstance(domain,str):
                    invalid_domains.append(repr(domain))
                    continue
                candidate=domain.replace(chr(92)+".", ".")
                if re.match(r"^(?:applinks|webcredentials|activitycontinuation|appclips):(?:\*\.)?[A-Za-z0-9.-]+(?::[0-9]+)?(?:\?.*)?$",candidate):
                    valid_domains.append(candidate)
                else:
                    invalid_domains.append(domain)
            if invalid_domains:
                print(f"::notice::Ignoring non-domain Associated Domains entries for {identifier}: {invalid_domains!r}. Custom URL schemes remain in the app's Info.plist and do not need provisioning-profile entitlements.")
            normalized=valid_domains
            if not normalized:
                continue
            # A true profile grant authorizes the domain list. If Apple emits
            # a concrete allowlist instead, retain only the entries it grants.
            if allowed.get(key) is True:
                result[key]=normalized
                continue
            if isinstance(allowed.get(key),list):
                accepted=[domain for domain in normalized if any(_profile_value_allows(grant,domain) for grant in allowed[key])]
                rejected=sorted(set(normalized)-set(accepted))
                if rejected:
                    print(f"::warning::Omitting Associated Domains not authorized by the generated profile for {identifier}: {rejected!r}.")
                if accepted:
                    result[key]=accepted
                continue
        if key not in allowed or not _profile_value_allows(allowed[key],normalized):
            # The source IPA may request entitlements that this Apple team
            # cannot enable (including managed capabilities that are not
            # exposed by the App Store Connect API). Never let one such
            # optional entitlement abort signing of the whole app: omit it
            # from the new signature and make the loss explicit in the log.
            reason = "is absent from" if key not in allowed else "does not match"
            print(
                f"::warning::Omitting unsupported source entitlement {key!r}={normalized!r} "
                f"from {identifier}: it {reason} the generated provisioning profile. "
                "Signing will continue without this entitlement; the related app feature "
                "may not work unless Apple grants the entitlement and a new profile is generated."
            )
            continue
        result[key]=normalized
    result["application-identifier"]=prefix+"."+(registered_app_id or identifier)
    result["com.apple.developer.team-identifier"]=team_id
    result["get-task-allow"]=expected_get_task_allow
    return result

def profile_plist(path,work):
    raw=run("security","cms","-D","-i",str(path),capture=True)
    return plistlib.loads(raw.encode())

def sign_bundle(bundle,profile,identity,work,enabled_udids,team_id,expected_get_task_allow,expected_profile_type,source_entitlements,skipped_entitlements=None,registered_app_id=None,app_groups_override=None):
    data=profile_plist(profile,work); allowed=data.get("Entitlements",{})
    identifier=bid(bundle); appid=allowed.get("application-identifier","")
    prefix=appid.split(".",1)[0]
    expected_appid=prefix+"."+(registered_app_id or identifier)
    if not prefix or not _profile_value_allows(appid,expected_appid):
        raise RuntimeError(f"Provisioning profile application-identifier mismatch for {identifier}: expected exact or wildcard authorization for {expected_appid!r}, got {appid!r}.")
    prefixes=data.get("ApplicationIdentifierPrefix",[])
    teams=data.get("TeamIdentifier",[])
    if prefix not in prefixes or team_id not in teams or allowed.get("com.apple.developer.team-identifier") != team_id:
        raise RuntimeError(f"Provisioning profile team/prefix mismatch for {identifier}: prefix={prefix!r}, prefixes={prefixes!r}, team={teams!r}, entitlement_team={allowed.get('com.apple.developer.team-identifier')!r}, signing_team={team_id!r}.")
    expiry=data.get("ExpirationDate")
    if not expiry or expiry.timestamp() <= time.time():
        raise RuntimeError(f"Provisioning profile for {identifier} is missing an expiration date or has expired.")
    provisioned=data.get("ProvisionedDevices")
    if expected_profile_type=="IOS_APP_DEVELOPMENT":
        if data.get("ProvisionsAllDevices") is True or not isinstance(provisioned,list) or not provisioned:
            raise RuntimeError(f"Provisioning profile for {identifier} is not a device-scoped Development profile.")
        missing=sorted(set(enabled_udids)-set(provisioned))
        if missing:
            raise RuntimeError(f"Provisioning profile for {identifier} omits {len(missing)} enabled registered device(s): {', '.join(missing)}")
    elif expected_profile_type=="IOS_APP_ADHOC":
        if data.get("ProvisionsAllDevices") is True or not isinstance(provisioned,list) or not provisioned:
            raise RuntimeError(f"Provisioning profile for {identifier} is not a device-scoped Ad Hoc distribution profile.")
        missing=sorted(set(enabled_udids)-set(provisioned))
        if missing:
            raise RuntimeError(f"Ad Hoc profile for {identifier} omits {len(missing)} enabled registered device(s): {', '.join(missing)}")
    elif expected_profile_type=="IOS_APP_STORE":
        if data.get("ProvisionsAllDevices") is True or provisioned:
            raise RuntimeError(f"Provisioning profile for {identifier} is not an App Store distribution profile.")
    else:
        raise RuntimeError(f"Unsupported expected provisioning profile type: {expected_profile_type!r}")
    if allowed.get("get-task-allow") is not expected_get_task_allow:
        expected="enable" if expected_get_task_allow else "disable"
        raise RuntimeError(f"Provisioning profile for {identifier} does not explicitly {expected} get-task-allow for this signing mode.")
    certs=data.get("DeveloperCertificates",[])
    identity_sha1=identity.replace(" ","").upper()
    profile_cert_hashes={hashlib.sha1(cert).hexdigest().upper() for cert in certs}
    if identity_sha1 not in profile_cert_hashes:
        raise RuntimeError(f"Provisioning profile for {identifier} does not contain the distribution certificate used to sign it (SHA-1 {identity_sha1}).")
    if source_entitlements.get(EVA) is True and allowed.get(EVA) is not True:
        raise RuntimeError(
            f"Provisioning profile for Chromium bundle {identifier} does not authorize {EVA}. "
            "This entitlement is required for Chromium's PartitionAlloc address-space reservation; "
            "without it the app can crash at launch in PartitionAddressSpace::Init()/HandlePoolAllocFailure(). "
            "In Apple Developer > Certificates, Identifiers & Profiles > Identifiers, open this exact App ID, "
            "enable Extended Virtual Addressing, save it, then rerun signing so a new profile is generated."
        )
    ent=build_signing_entitlements(source_entitlements,allowed,identifier,team_id,expected_get_task_allow,skipped_entitlements,registered_app_id,app_groups_override)
    if identifier.startswith("com.tling0001.chrome"):
        groups=allowed.get("com.apple.security.application-groups",[])
        expected={"group.com.tling0001.chrome","group.com.tling0001.common"}
        if not expected.issubset(set(groups)):
            missing=", ".join(sorted(expected-set(groups)))
            print(f"::warning::Profile for {identifier} is missing Chromium App Groups: {missing}. APP_GROUPS is enabled, but the group containers must be registered and assigned to this App ID in the Apple Developer portal.")
    (bundle/"embedded.mobileprovision").write_bytes(profile.read_bytes())
    ep=work/(re.sub(r"[^A-Za-z0-9_.-]","_",identifier)+".plist")
    ep.write_bytes(plistlib.dumps(ent,fmt=plistlib.FMT_XML,sort_keys=True))
    run("codesign","--force","--sign",identity,"--timestamp=none","--entitlements",str(ep),str(bundle))
    run("codesign","--verify","--strict","--verbose=2",str(bundle))
    if source_entitlements.get(EVA) is True:
        signed_entitlements=read_source_entitlements(bundle)
        if signed_entitlements.get(EVA) is not True:
            raise RuntimeError(f"Final signature for Chromium bundle {identifier} is missing required {EVA}=true.")
    details=subprocess.run(["codesign","-dv","--verbose=4",str(bundle)],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True)
    signature=details.stdout+details.stderr
    signed_id=re.search(r"^Identifier=(.+)$",signature,re.MULTILINE)
    signed_team=re.search(r"^TeamIdentifier=(.+)$",signature,re.MULTILINE)
    if not signed_id or signed_id.group(1).strip()!=identifier or not signed_team or signed_team.group(1).strip()!=team_id:
        raise RuntimeError(f"Final code signature metadata mismatch for {identifier}: {signature[-1800:]}")

def main():
    if len(sys.argv) not in (3,4,5): raise SystemExit("usage: apple_sign_ipa.py INPUT.ipa OUTPUT.ipa [adhoc|development|appstore] [CUSTOM_MAIN_BUNDLE_ID]")
    mode=(sys.argv[3] if len(sys.argv)>=4 else env("SIGNING_MODE","adhoc")).lower()
    if mode not in ("adhoc","development","appstore"):
        raise RuntimeError("SIGNING_MODE must be 'adhoc', 'development', or 'appstore'.")
    certificate_type="IOS_DEVELOPMENT" if mode=="development" else "IOS_DISTRIBUTION"
    profile_type={"development":"IOS_APP_DEVELOPMENT","adhoc":"IOS_APP_ADHOC","appstore":"IOS_APP_STORE"}[mode]
    expected_get_task_allow=(mode=="development")
    app_groups_raw=env("APP_GROUPS_OVERRIDE")
    app_groups_override=None
    if app_groups_raw:
        app_groups_override=list(dict.fromkeys(item.strip() for item in app_groups_raw.split(",") if item.strip()))
        invalid_groups=[group for group in app_groups_override if not re.fullmatch(r"group\.[A-Za-z0-9.-]+",group)]
        if not app_groups_override or invalid_groups:
            raise RuntimeError("APP_GROUPS_OVERRIDE must be a comma-separated list of valid group.* identifiers.")
        print("Overriding App Group entitlements on every app/extension bundle with: "+", ".join(app_groups_override))
    minimum_ios_version=env("MINIMUM_IOS_VERSION")
    if minimum_ios_version:
        if not re.fullmatch(r"\d+(?:\.\d+){0,3}",minimum_ios_version):
            raise RuntimeError("MINIMUM_IOS_VERSION must be a numeric version such as '15.0' or '16.4.1'.")
        parts=[int(part) for part in minimum_ios_version.split(".")]
        if any(part < 0 for part in parts):
            raise RuntimeError("MINIMUM_IOS_VERSION components must be non-negative.")
        minimum_ios_version=".".join(str(part) for part in parts)
        print(f"Overriding MinimumOSVersion in every app/extension bundle to iOS {minimum_ios_version}.")
    skip_nested_code_signing=env("SKIP_NESTED_CODE_SIGNING","false").lower() in ("1","true","yes","on")
    if skip_nested_code_signing:
        print("::warning::Nested Mach-O binaries and frameworks will NOT be re-signed. Their existing signatures are preserved; the app and extension bundles will still be signed. This can produce an IPA that will not install or launch if nested code signatures are missing or incompatible.")
    print(f"Signing mode: {mode} ({certificate_type}, {profile_type})")
    source,out=Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve()
    if not source.is_file(): raise RuntimeError("Input IPA does not exist: "+str(source))
    work=Path("apple-signing-work").resolve(); work.mkdir(parents=True,exist_ok=True)
    apple=Apple()
    enabled=[]
    if mode!="appstore":
        devices=apple.devices()
        enabled=[d for d in devices if d.get("attributes",{}).get("status")=="ENABLED"]
        if not enabled: raise RuntimeError("No ENABLED iOS devices registered with this Apple team.")
        if len(enabled)>100: raise RuntimeError(f"Found {len(enabled)} enabled iOS devices; Ad Hoc profiles support at most 100.")
        print(f"Including all {len(enabled)} enabled registered iOS devices; no UDID input is needed.")
    else:
        print("App Store signing: device registration is not required.")
    unpack=work/"unpacked"; unpack.mkdir(exist_ok=True)
    run("ditto","-x","-k",str(source),str(unpack))
    payload=unpack/"Payload"; roots=list(payload.glob("*.app"))
    if len(roots)!=1: raise RuntimeError(f"Expected one Payload/*.app, found {len(roots)}.")
    root=roots[0]
    bundles=[p for p in root.rglob("*") if p.is_dir() and p.suffix in (".app",".appex")]+[root]
    bundles=sorted(set(bundles),key=lambda p:len(p.parts),reverse=True)

    # Capture source app/extension entitlement requests before rewriting IDs
    # or replacing any existing signatures.
    source_entitlements_by_original={bid(bundle):read_source_entitlements(bundle) for bundle in bundles}
    display_names_by_original={bid(bundle):display_name_for_bundle(bundle) for bundle in bundles}

    # The .tling suffix creates team-specific explicit identifiers even when
    # the source IPA uses upstream Chromium bundle IDs.
    identifiers=[bid(bundle) for bundle in bundles]
    if len(set(identifiers)) != len(identifiers):
        raise RuntimeError("The source IPA contains duplicate app/extension bundle identifiers.")

    # Preserve the source bundle IDs. App Store Connect registration is
    # attempted with each exact identifier first; wildcard App IDs are only
    # used as progressively broader provisioning fallbacks.
    root_info=plistlib.loads((root/"Info.plist").read_bytes())
    root_original=root_info.get("CFBundleIdentifier")
    if not root_original:
        raise RuntimeError("Main app is missing CFBundleIdentifier.")
    root_base=re.sub(r"(?:\.tling)+$", "", root_original)
    custom_main_bundle_id=(sys.argv[4].strip() if len(sys.argv)==5 else env("CUSTOM_MAIN_BUNDLE_ID"))
    root_updated=resolve_root_bundle_id(root_original,custom_main_bundle_id)
    if custom_main_bundle_id:
        print(f"Using explicitly requested custom main app bundle identifier: {root_updated}")

    # Keep every CFBundleIdentifier exactly as supplied by the source IPA.
    # App Store Connect registration may use a separate .tling-suffixed ID;
    # the profile's application-identifier entitlement is then checked against
    # that registered ID while the code-signature Identifier remains original.
    is_chromium=root_base.startswith("com.tling0001.chrome")
    is_reynard=(root_base=="com.minh-ton.Reynard")
    if root_updated != root_original:
        print(f"Normalized main app bundle identifier: {root_original} -> {root_updated}")
    rewritten={}
    for bundle in bundles:
        info=bundle/"Info.plist"
        metadata=plistlib.loads(info.read_bytes())
        original=metadata.get("CFBundleIdentifier")
        if not original:
            raise RuntimeError("Missing CFBundleIdentifier: "+str(bundle))
        if bundle == root:
            updated=root_updated
        elif original.startswith(root_original+"."):
            child_suffix=original[len(root_original):]
            updated=root_updated+child_suffix
        else:
            raise RuntimeError(
                f"Embedded executable bundle {original!r} is not inside the main app "
                f"bundle-ID namespace {root_original!r}; refusing to produce an invalid IPA."
            )
        if updated in rewritten.values():
            raise RuntimeError("Bundle ID rewriting produced a duplicate identifier: "+updated)
        # Update companion-bundle references before setting the rewritten
        # CFBundleIdentifier. Otherwise the newly assigned ID itself matches
        # the old prefix and gets rewritten a second time (e.g. .tling.tling).
        def rewrite_references(value):
            if isinstance(value,dict):
                return {k:rewrite_references(v) for k,v in value.items()}
            if isinstance(value,list):
                return [rewrite_references(v) for v in value]
            if isinstance(value,str):
                if value == root_original:
                    return root_updated
                if value.startswith(root_original+"."):
                    child_suffix=value[len(root_original):]
                    return root_updated+child_suffix
            return value
        metadata=rewrite_references(metadata)
        metadata["CFBundleIdentifier"]=updated
        if minimum_ios_version:
            previous_minimum=metadata.get("MinimumOSVersion")
            metadata["MinimumOSVersion"]=minimum_ios_version
            print(
                f"Set MinimumOSVersion for {updated}: "
                f"{previous_minimum or 'not declared'} -> {minimum_ios_version}"
            )
        info.write_bytes(plistlib.dumps(metadata,fmt=plistlib.FMT_XML,sort_keys=True))
        rewritten[original]=updated
        print(f"Rewrote bundle identifier: {original} -> {updated}")

    identifiers=[bid(bundle) for bundle in bundles]
    if bid(root) != root_updated:
        raise RuntimeError(
            f"Main app bundle ID override was not applied: expected {root_updated!r}, "
            f"found {bid(root)!r}."
        )
    if any(not identifier.startswith(root_updated + ".") and identifier != root_updated for identifier in identifiers):
        raise RuntimeError("Internal error: an embedded executable bundle is outside the rewritten main app bundle-ID namespace.")

    # Provisioning starts only after the IPA's IDs pass the ownership check
    # and all bundle identifiers have been rewritten.
    p12,pw,cert_id=signing_cert(apple,work,certificate_type,mode)

    # Import only after signing_cert has returned a real P12 and password.
    # Keep keychain creation after IPA ownership validation as well, so a
    # rejected upstream IPA never leaves an unnecessary signing identity.
    keychain=Path(env("RUNNER_TEMP","/tmp"))/"chromium-auto-sign.keychain-db"
    kp=secrets.token_urlsafe(24)
    run("security","create-keychain","-p",kp,str(keychain))
    run("security","set-keychain-settings","-lut","21600",str(keychain))
    run("security","unlock-keychain","-p",kp,str(keychain))
    # macOS Keychain import can reject OpenSSL 3 PKCS#12 files using modern PBES2
    # algorithms. Re-export the identity using legacy-compatible P12 encryption.
    compat_key=work/"compat-key.pem"; compat_cert=work/"compat-cert.pem"; compat_p12=work/"compat-signing.p12"
    run("openssl","pkcs12","-legacy","-in",str(p12),"-nocerts","-nodes","-passin","pass:"+pw,"-out",str(compat_key))
    run("openssl","pkcs12","-legacy","-in",str(p12),"-clcerts","-nokeys","-passin","pass:"+pw,"-out",str(compat_cert))
    compat_pw=secrets.token_urlsafe(30)
    compat_args=("openssl","pkcs12","-export","-inkey",str(compat_key),"-in",str(compat_cert),"-out",str(compat_p12),"-passout","pass:"+compat_pw)
    try:
        run("openssl","pkcs12","-export","-legacy",*compat_args[3:])
    except subprocess.CalledProcessError:
        run(*compat_args)
    run("security","import",str(compat_p12),"-k",str(keychain),"-P",compat_pw,"-T","/usr/bin/codesign","-T","/usr/bin/security")
    run("security","set-key-partition-list","-S","apple-tool:,apple:","-s","-k",kp,str(keychain))
    run("security","list-keychains","-d","user","-s",str(keychain))
    ident=run("security","find-identity","-v","-p","codesigning",str(keychain),capture=True)
    m=re.search(r"([0-9A-F]{40})",ident)
    if not m: raise RuntimeError("Imported P12 is not a valid Apple code-signing identity.")
    identity=m.group(1)
    # Read the Apple Team ID from the actual signing certificate, not from the profile.
    cert_file=work/"signing-cert.pem"
    run("openssl","pkcs12","-legacy","-in",str(p12),"-clcerts","-nokeys","-passin","pass:"+pw,"-out",str(cert_file))
    subject=run("openssl","x509","-in",str(cert_file),"-noout","-subject",capture=True)
    team_match=re.search(r"OU\s*=\s*([A-Z0-9]+)",subject)
    team_id=team_match.group(1) if team_match else env("APPLE_TEAM_ID")
    if not team_id:
        raise RuntimeError("Could not determine Apple Team ID from the signing certificate.")

    profile_dir=work/"profiles"; profile_dir.mkdir(exist_ok=True)
    source_entitlements_by_updated={rewritten[original]:values for original,values in source_entitlements_by_original.items()}
    display_names_by_updated={rewritten[original]:value for original,value in display_names_by_original.items()}
    skipped_entitlements_by_bundle={}
    registered_app_ids={}
    # Register the main app first. Every embedded extension's Apple App ID
    # must remain beneath this selected main App ID namespace. In particular,
    # when the main app uses the .tling fallback, extensions become
    # <main-id>.tling.<extension-suffix>, not <extension-id>.tling.
    root_identifier=bid(root)
    root_app_id,root_registered_app_id=appid_with_fallback(
        apple,root_identifier,
        display_names_by_updated.get(root_identifier,root_identifier.rsplit(".",1)[-1])
    )
    registered_app_ids[root_identifier]=root_registered_app_id
    for bundle in bundles:
        identifier=bid(bundle)
        if bundle == root:
            app_id,registered_app_id=root_app_id,root_registered_app_id
        else:
            app_id,registered_app_id=appid_for_embedded_bundle(
                apple,identifier,
                display_names_by_updated.get(identifier,identifier.rsplit(".",1)[-1]),
                root_identifier,root_registered_app_id
            )
            registered_app_ids[identifier]=registered_app_id
        uses_wildcard_app_id=registered_app_id.endswith(".*")
        requested=source_entitlements_by_updated.get(identifier,{})
        requested=required_source_entitlements(is_chromium,bundle,root,requested)
        if chromium_bundle_requires_eva(is_chromium,bundle,root):
            source_entitlements_by_updated[identifier]=requested
            print(f"Requiring {EVA}=true for Chromium allocator executable bundle {identifier}.")
        if is_reynard and bundle == root and "com.apple.developer.kernel.increased-memory-limit" not in requested:
            # Reynard's upstream 0.22.x build declares this requirement in its
            # target configuration, but its --no-signing IPA may omit the
            # expanded entitlement plist. Preserve the known requirement.
            requested=dict(requested)
            requested["com.apple.developer.kernel.increased-memory-limit"]=True
            source_entitlements_by_updated[identifier]=requested
            print("::notice::Added Reynard's documented increased-memory-limit entitlement requirement because the unsigned source IPA did not carry entitlement metadata.")
        if app_groups_override is not None:
            requested=dict(requested)
            original_groups=requested.get("com.apple.security.application-groups",[])
            original_groups=original_groups if isinstance(original_groups,list) else []
            removed_groups=sorted(set(group for group in original_groups if group not in app_groups_override))
            requested["com.apple.security.application-groups"]=list(app_groups_override)
            source_entitlements_by_updated[identifier]=requested
            if removed_groups:
                print(
                    f"Replacing App Groups for {identifier}; removing groups not in the override: "
                    + ", ".join(str(group) for group in removed_groups)
                )
            else:
                print(f"Setting the exact App Group list for {identifier}: "+", ".join(app_groups_override))
        detected_capabilities=capabilities_for_entitlements(requested)
        if app_groups_override is not None and "APP_GROUPS" not in detected_capabilities:
            detected_capabilities.append("APP_GROUPS")
        skipped_capabilities=set()
        if uses_wildcard_app_id:
            if app_groups_override is not None:
                raise RuntimeError(
                    f"Cannot apply APP_GROUPS_OVERRIDE to {identifier}: its selected Apple App ID "
                    f"{registered_app_id!r} is a wildcard. App Groups require an explicit App ID."
                )
            # Apple's wildcard App IDs cannot enable explicit app capabilities.
            # Keep the IPA's bundle IDs intact and omit only the entitlements
            # that the wildcard provisioning profile cannot authorize.
            skipped_capabilities.update(detected_capabilities)
            print(f"::warning::Using wildcard App ID {registered_app_id} for {identifier}; explicit capabilities cannot be enabled on wildcard App IDs and their corresponding entitlements will be omitted.")
        else:
            if detected_capabilities:
                capability_list=", ".join(detected_capabilities)
                print(f"Entitlement capability requests for {identifier}: {capability_list}")
            for capability in detected_capabilities:
                if not apple.ensure_capability(app_id,capability,identifier):
                    skipped_capabilities.add(capability)
            if app_groups_override is not None and "APP_GROUPS" in skipped_capabilities:
                raise RuntimeError(
                    f"Apple did not enable App Groups for {identifier}; APP_GROUPS_OVERRIDE cannot be applied."
                )
        skipped_entitlements_by_bundle[identifier]={
            key for key,capability in ENTITLEMENT_CAPABILITIES.items()
            if key in requested and capability in skipped_capabilities
        }
        # Preserve the known Chromium integrations even when an upstream
        # unsigned IPA omitted its original entitlement metadata.
        if is_chromium:
            if uses_wildcard_app_id:
                skipped_entitlements_by_bundle.setdefault(identifier,set()).add("com.apple.security.application-groups")
                skipped_entitlements_by_bundle.setdefault(identifier,set()).add("com.apple.developer.authentication-services.autofill-credential-provider")
            else:
                if not apple.ensure_capability(app_id,"APP_GROUPS",identifier):
                    if app_groups_override is not None:
                        raise RuntimeError(f"Could not enable App Groups for {identifier}; cannot apply APP_GROUPS_OVERRIDE.")
                    skipped_entitlements_by_bundle.setdefault(identifier,set()).add("com.apple.security.application-groups")
                if bundle == root or identifier.endswith(".CredentialProviderExtension"):
                    if not apple.ensure_capability(app_id,"AUTOFILL_CREDENTIAL_PROVIDER",identifier):
                        skipped_entitlements_by_bundle.setdefault(identifier,set()).add("com.apple.developer.authentication-services.autofill-credential-provider")
        unmapped=sorted(key for key in requested if key not in ENTITLEMENT_CAPABILITIES and key not in {
            "application-identifier","com.apple.developer.team-identifier","get-task-allow",
            "keychain-access-groups"
        })
        for key in unmapped:
            print(f"::notice::Source entitlement {key!r} has no automatic App Store Connect capability mapping. The profile will be checked for authorization; managed/custom entitlements may require prior Apple approval or manual portal configuration.")
        filename=re.sub(r"[^A-Za-z0-9_.-]","_",identifier)+".mobileprovision"
        profile=profile_dir/filename
        profile_label={"development":"Development","adhoc":"Ad Hoc","appstore":"App Store"}[mode]
        app_name=display_names_by_updated.get(identifier,identifier.rsplit(".",1)[-1])
        required_profile_entitlements=[
            key for key in requested
            if (key in ENTITLEMENT_CAPABILITIES or key == EVA)
            and key not in skipped_entitlements_by_bundle.get(identifier,set())
        ]
        if app_groups_override is not None and "com.apple.security.application-groups" not in required_profile_entitlements:
            required_profile_entitlements.append("com.apple.security.application-groups")
        data=apple.profile(
            app_name+" "+profile_label,app_id,cert_id,[d["id"] for d in enabled],
            profile,profile_type,required_profile_entitlements
        )
        print(f"Created {profile_label} profile for {identifier} ({data.get('id')}).")
        # Provisioning profiles are persisted by Apple and are fetched/reused
        # through Apple.profile() on subsequent runs. Mirroring one GitHub secret
        # per app/extension wastes the repository's hard 100-secret allowance;
        # these profile secrets are never read by this signer. Keep certificates
        # and passwords in GitHub Secrets, but let App Store Connect own profiles.
        print(f"{profile_label} profile is stored in the Apple Developer account and will be reused through the App Store Connect API.")
        if app_groups_override is not None:
            profile_groups=profile_plist(profile,work).get("Entitlements",{}).get("com.apple.security.application-groups",[])
            missing_groups=[group for group in app_groups_override if not isinstance(profile_groups,list) or not any(_profile_value_allows(grant,group) for grant in profile_groups)]
            if missing_groups:
                raise RuntimeError(f"Generated profile for {identifier} does not authorize App Group(s) {missing_groups!r}. Associate them with this exact App ID in the Apple Developer portal and rerun.")
        if is_reynard and bundle == root:
            profile_entitlements=profile_plist(profile,work).get("Entitlements",{})
            if profile_entitlements.get("com.apple.developer.kernel.increased-memory-limit") is not True:
                skipped_entitlements_by_bundle.setdefault(bid(bundle),set()).add("com.apple.developer.kernel.increased-memory-limit")
                print("::warning::Omitting com.apple.developer.kernel.increased-memory-limit from Reynard because Apple's profile does not authorize it. Signing will continue, but the app may have reduced memory limits or fail to launch if it requires this entitlement.")
    # Sign every actual Mach-O executable/library before signing containing
    # frameworks, extensions, and the main app. Gecko ships bare Mach-O files
    # such as Frameworks/XUL which have no .dylib or .framework suffix; an
    # extension-based scan silently skipped them and caused dyld to reject XUL.
    macho_files=[p for p in root.rglob("*") if is_macho(p)]
    frameworks=sorted(
        (p for p in root.rglob("*.framework") if p.is_dir()),
        key=lambda x:len(x.parts),reverse=True
    )
    if not macho_files:
        raise RuntimeError("No Mach-O code was found inside the app.")
    print(f"Found {len(macho_files)} Mach-O code file(s) and {len(frameworks)} framework(s).")
    if skip_nested_code_signing:
        print("Skipping all nested Mach-O and framework signing; existing signatures and contents are left untouched.")
    else:
        for p in sorted(macho_files,key=lambda x:len(x.parts),reverse=True):
            # Always replace existing signatures so every code object is signed
            # consistently with the signing identity selected for this workflow.
            run("codesign","--force","--sign",identity,"--timestamp=none",str(p))
            print("Resigned Mach-O:",p.relative_to(root))

        # Frameworks are bundles, so resign them after their inner Mach-O files.
        for framework in frameworks:
            run("codesign","--force","--sign",identity,"--timestamp=none",str(framework))
            run("codesign","--verify","--strict","--verbose=2",str(framework))
            print("Resigned framework:",framework.relative_to(root))

    # Provisioned .appex/.app bundles are signed last, deepest first, with the
    # exact entitlements authorized by their matching Ad Hoc profiles.
    for bundle in bundles:
        profile=profile_dir/(re.sub(r"[^A-Za-z0-9_.-]","_",bid(bundle))+".mobileprovision")
        identifier=bid(bundle)
        sign_bundle(bundle,profile,identity,work,{d.get('attributes',{}).get('udid') for d in enabled} if mode!="appstore" else set(),team_id,expected_get_task_allow,profile_type,source_entitlements_by_updated.get(identifier,{}),skipped_entitlements_by_bundle.get(identifier,set()),registered_app_ids.get(identifier,identifier),app_groups_override)

    # Verify each Mach-O independently after its containing bundles have been
    # signed, then verify the complete app seal recursively.
    if not skip_nested_code_signing:
        for p in macho_files:
            run("codesign","--verify","--strict","--verbose=2",str(p))
        run("codesign","--verify","--deep","--strict","--verbose=2",str(root))
    else:
        # Verify the top-level app signature without recursively requiring the
        # nested code objects that this explicit option intentionally preserves.
        run("codesign","--verify","--strict","--verbose=2",str(root))
    out.parent.mkdir(parents=True,exist_ok=True)
    if out.exists(): out.unlink()
    run("ditto","-c","-k","--sequesterRsrc","--keepParent",str(payload),str(out))
    print(run("shasum","-a","256",str(out),capture=True).strip())
    nested_status="not re-signed" if skip_nested_code_signing else "signed and verified"
    device_summary=f"{len(enabled)} registered enabled devices" if mode!="appstore" else "no device registration required"
    print(f"{mode.capitalize()} IPA packaged; nested Mach-O/framework code {nested_status}. {len(macho_files)} Mach-O file(s), {len(frameworks)} framework(s), {len(bundles)} app/extension bundle(s), {device_summary}.")
    if is_chromium:
        print("If App Group warnings appeared, register group.com.tling0001.chrome and group.com.tling0001.common in Certificates, Identifiers & Profiles, then assign both groups to every Chromium app/extension App ID before relying on cross-extension sharing.")

if __name__=="__main__":
    try: main()
    except subprocess.CalledProcessError as e:
        print(f"::error::Signing command failed: {e}",file=sys.stderr); raise
    except Exception as e:
        print(f"::error::{e}",file=sys.stderr); raise