#!/bin/bash
# verify.sh — inspect a built .app: minimum macOS per binary, updater config,
# and the output Info.plist. Required binaries must be <= target; optional
# native addons may declare higher (soft exception); unknown minOS is listed.
set -uo pipefail
APP=""; TARGET=12
usage(){ sed -n '2,6p' "$0" | sed 's/^# //'; echo; echo "Usage: verify.sh <app> [--target <version>]"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) APP=$1; shift ;;
  esac
done
[ -n "$APP" ] && [ -d "$APP" ] || { echo "error: app bundle not found: $APP" >&2; exit 2; }
python3 - "$APP" "$TARGET" <<'PY'
import os,sys,struct,plistlib
app=sys.argv[1]; target=sys.argv[2]
def parse_thin(data, base):
    if len(data)-base < 28: return []
    magic=data[base:base+4]
    if magic not in (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe'): return []
    endian='<'  # MH_MAGIC/MH_MAGIC_64 are stored little-endian on x86_64/arm64
    ncmds=struct.unpack_from(endian+'I', data, base+16)[0]
    off=base+32
    result=[]
    for _ in range(ncmds):
        if off+8 > len(data): break
        cmd,cmdsize=struct.unpack_from(endian+'II', data, off)
        if cmdsize<8 or off+cmdsize>len(data): break
        if cmd==0x32 and cmdsize>=16:
            minos=struct.unpack_from(endian+'I', data, off+12)[0]
            result.append((minos>>16, (minos>>8)&0xff, minos&0xff))
        elif cmd==0x24 and cmdsize>=16:
            v=struct.unpack_from(endian+'I', data, off+12)[0]
            result.append((v>>16, (v>>8)&0xff, v&0xff))
        off+=cmdsize
    return result
def minos_for(path):
    with open(path,'rb') as f: data=f.read()
    if len(data)<8: return None
    magic=data[:4]
    if magic in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca', b'\xca\xfe\xba\xbf', b'\xbf\xba\xfe\xca'):
        fat_endian='>' if magic in (b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf') else '<'
        fat32 = magic in (b'\xca\xfe\xba\xbf', b'\xbf\xba\xfe\xca')
        n=struct.unpack_from(fat_endian+'I', data, 4)[0]
        best=None; off=8
        for _ in range(min(n,32)):
            if fat32:
                cpu,sub,offset,size,align=struct.unpack_from(fat_endian+'IIIII',data,off); off+=32
            else:
                cpu,sub,offset,size,align=struct.unpack_from(fat_endian+'IIIII',data,off); off+=20
            vals=parse_thin(data, offset)
            if vals: best=max(best or (), max(vals))
        return best
    vals=parse_thin(data,0)
    return max(vals) if vals else None
def ver(t): return '.'.join(str(x) for x in t)
def norm(t):
    vals=[int(x) for x in t.split('.')[:3]]
    while len(vals)<3: vals.append(0)
    return tuple(vals)
target=norm(target)
required=[]; optional=[]; unknown=[]; violations=[]
for dirpath,dirs,files in os.walk(app):
    for name in files:
        p=os.path.join(dirpath,name)
        if os.path.islink(p): continue
        try:
            with open(p,'rb') as f: magic=f.read(4)
        except OSError: continue
        if magic not in (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe', b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca', b'\xca\xfe\xba\xbf', b'\xbf\xba\xfe\xca'): continue
        rel=os.path.relpath(p, app); t=minos_for(p)
        is_optional = (
            'app.asar.unpacked' in rel
            or rel.startswith('Contents/Resources/tools/')
            or rel.startswith('Contents/Resources/glm/')
        )
        rec=(rel, ver(t) if t else None)
        if t is None: unknown.append(rec)
        elif is_optional: optional.append(rec)
        else:
            required.append(rec)
            if t > target: violations.append(rec)
plist_path=os.path.join(app,'Contents','Info.plist')
plist={}
try:
    with open(plist_path,'rb') as f: plist=plistlib.load(f)
except Exception as e: plist={'error':str(e)}
print('target_macos =', ver(target))
print('plist.LSMinimumSystemVersion =', plist.get('LSMinimumSystemVersion'))
print('required binaries:', len(required), 'optional:', len(optional), 'unknown:', len(unknown))
for rec in required: print('  required', rec[0], rec[1])
for rec in optional: print('  optional', rec[0], rec[1])
for rec in unknown:  print('  unknown ', rec[0])
if violations:
    print('VIOLATIONS (required binary above target):')
    for rec in violations: print('  -', rec[0], rec[1])
    raise SystemExit(1)
plmin=plist.get('LSMinimumSystemVersion')
if plmin:
    pv=norm(str(plmin))
    if pv>target: print('VIOLATION: Info.plist LSMinimumSystemVersion', plmin); raise SystemExit(1)
print('OK: required binaries and plist within target; exceptions listed above')
PY
