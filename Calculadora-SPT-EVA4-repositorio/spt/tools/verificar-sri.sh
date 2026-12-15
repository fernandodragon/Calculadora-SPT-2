#!/usr/bin/env bash
# Verifica que el hash SRI declarado en index.html coincide con el archivo real del CDN.
# Uso:  bash tools/verificar-sri.sh      (requiere Internet, curl y openssl)
URL="https://cdnjs.cloudflare.com/ajax/libs/xlsx/0.18.5/xlsx.full.min.js"
REAL="sha384-$(curl -fsSL "$URL" | openssl dgst -sha384 -binary | openssl base64 -A)"
DECL="$(grep -o "sha384-[A-Za-z0-9+/=]*" index.html | head -1)"
echo "Declarado en index.html: $DECL"
echo "Calculado desde el CDN : $REAL"
[ "$REAL" = "$DECL" ] && echo "OK: los hashes coinciden." || { echo "ERROR: NO coinciden. Reemplaza XLSX_SRI en index.html por el valor calculado."; exit 1; }
