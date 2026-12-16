#!/bin/bash
# 用法：verify.sh [port]   對 127.0.0.1:port 跑固定案例，輸出「案例|HTTP|verdict」
P=${1:-8901}; K="test-key-1216"; B="http://127.0.0.1:$P"; W=$(mktemp -d)
python3 - "$W" <<'PY'
import sys, os, zlib, zipfile
w = sys.argv[1]
open(f"{w}/clean.txt","w").write("hello this is a normal meeting note\nagenda: budget review\n")
open(f"{w}/eicar.txt","w").write("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
open(f"{w}/run.exe","wb").write(b"MZ" + b"\x00"*200)
open(f"{w}/dlp.txt","w").write("db password=Sup3rS3cret!99\napi_key=AKIAIOSFODNN7EXAMPLE\n身分證 A123456789\n")
open(f"{w}/rand.bin","wb").write(os.urandom(200000))
open(f"{w}/ok.sh","w").write("echo hi\n")
with zipfile.ZipFile(f"{w}/bomb.zip","w",zipfile.ZIP_DEFLATED) as z:
    z.writestr("zeros.bin", b"\x00"*(300*1024*1024))
PY
up(){ # 名稱 檔案 target [key]
  local name=$1 f=$2 t=$3 key=$4; local h=(); [ -n "$key" ] && h=(-H "x-api-key: $key")
  local out; out=$(curl -s -m 60 -w "\n%{http_code}" "${h[@]}" -F "file=@$f" "$B/upload?target=$t&nas_user=tester")
  local code=${out##*$'\n'}; local body=${out%$'\n'*}
  local v=$(echo "$body" | python3 -c 'import sys,json
try:
  d=json.load(sys.stdin); print(d.get("verdict") or d.get("detail") or "?")
except Exception: print("?")')
  echo "$name|$code|$v"
}
echo "health|$(curl -s -m 5 -o /dev/null -w '%{http_code}' $B/health)|-"
up nokey          $W/clean.txt home ""
up wrongkey       $W/clean.txt home bad
up clean_home     $W/clean.txt home $K
up clean_company  $W/clean.txt company $K
up eicar_company  $W/eicar.txt company $K
up exe_home       $W/run.exe home $K
up dlp_home       $W/dlp.txt home $K
up highentropy    $W/rand.bin home $K
up sh_company     $W/ok.sh company $K
up zipbomb_home   $W/bomb.zip home $K
rm -rf "$W"
