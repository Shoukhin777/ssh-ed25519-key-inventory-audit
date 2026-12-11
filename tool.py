# Created and owned by Shoukhin.
"""Inspect only explicitly supplied SSH Ed25519 public-key wire blobs."""
import argparse,base64,binascii,hashlib,hmac,json,re
PREFIX=b"ssh-ed25519"
def parse(s):
    if not isinstance(s,str) or not 1<=len(s)<=256 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}",s):raise ValueError("invalid public blob")
    try:raw=base64.b64decode(s,validate=True)
    except (ValueError,binascii.Error):raise ValueError("invalid public blob") from None
    if base64.b64encode(raw).decode("ascii")!=s:raise ValueError("noncanonical public blob")
    # SSH string encoding: 4-byte length + type, 4-byte length + key.
    header=len(PREFIX).to_bytes(4,"big")+PREFIX+(32).to_bytes(4,"big")
    if len(raw)!=len(header)+32 or not raw.startswith(header):raise ValueError("unsupported public blob structure")
    return raw
def fingerprint(raw):return "SHA256:"+base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
def audit(d):
    if not isinstance(d,dict):raise ValueError("object required")
    keys=d.get("keys")
    if not isinstance(keys,list) or len(keys)>10000:raise ValueError("invalid key inventory")
    seen=set();groups={};rows=[]
    for x in keys:
        if not isinstance(x,dict):raise ValueError("invalid key entry")
        i=x.get("id")
        if not isinstance(i,str) or not i.strip() or len(i)>128 or i in seen:raise ValueError("invalid key ID")
        seen.add(i);raw=parse(x.get("blob"));fp=fingerprint(raw);expected=x.get("expected")
        if expected is not None and (not isinstance(expected,str) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}",expected)):raise ValueError("invalid expected fingerprint")
        matches=hmac.compare_digest(fp,expected) if expected is not None else None
        groups.setdefault(fp,[]).append(i);rows.append({"id":i,"fingerprint":fp,"matches_expected":matches})
    duplicates=[{"fingerprint":fp,"ids":sorted(ids)} for fp,ids in sorted(groups.items()) if len(ids)>1]
    return {"key_count":len(rows),"keys":sorted(rows,key=lambda r:r["id"]),"duplicates":duplicates,
            "passed":bool(rows) and not duplicates and all(r["matches_expected"] is not False for r in rows)}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("file");a=p.parse_args()
    try:
        with open(a.file,encoding="utf-8") as f:r=audit(json.load(f))
        print(json.dumps(r,indent=2));return 0 if r["passed"] else 1
    except (OSError,ValueError):p.error("invalid Ed25519 public-key inventory")
if __name__=="__main__":raise SystemExit(main())
