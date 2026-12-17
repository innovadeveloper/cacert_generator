#!/usr/bin/env bash
# lab-tls.sh — Menú interactivo para gestionar un laboratorio TLS
# Compatible con macOS (LibreSSL) y OpenSSL 3
set -euo pipefail

# ---------- utilidades ----------
ask() {
  local prompt="$1" def="$2" resp
  read -r -p "$prompt [$def]: " resp || true
  echo "${resp:-$def}"
}

suggest_sibling() {
  local input="$1" suffix="$2" dir stem name
  dir="${input%/*}"
  name="${input##*/}"
  stem="${name%.*}"
  [[ "$stem" == "$name" ]] && stem="$name"
  if [[ "$dir" == "$input" ]]; then
    printf '%s%s' "$stem" "$suffix"
  else
    printf '%s/%s%s' "$dir" "$stem" "$suffix"
  fi
}

ask_yesno() {
  local prompt="$1" def="$2" resp
  read -r -p "$prompt [${def}]: " resp || true
  resp="${resp:-$def}"
  case "$resp" in
    s|S|si|Si|y|Y|yes) echo "s" ;;
    n|N|no) echo "n" ;;
    *) echo "$def" ;;
  esac
}

need_openssl() {
  command -v openssl >/dev/null 2>&1 || { echo "❌ openssl no encontrado."; exit 1; }
}
openssl_compatibilidad() {
  local version
  version=$(openssl version 2>&1)
  echo "OpenSSL/LibreSSL detectado: $version"
  case "$version" in
    *LibreSSL*|*"OpenSSL 1.1."*|*"OpenSSL 3."*)
      echo "✅ Modo de conversión RSA PKCS#1 compatible (openssl rsa -in ... -out ...)."
      ;;
    *)
      echo "⚠️ Versión no reconocida para conversión PKCS#1 automática. Usa LibreSSL o OpenSSL 1.1.x/3.x y vuelve a ejecutar."
      ;;
  esac
}
need_keytool() {
  command -v keytool >/dev/null 2>&1 || { echo "❌ keytool no encontrado (¿JDK instalado?)."; exit 1; }
}

detect_hash() {
  # Si el archivo ca.crt existe, intenta deducir el hash; si no, sha256
  if [[ -f "ca.crt" ]]; then
    local sig
    sig=$(openssl x509 -in ca.crt -noout -text 2>/dev/null | grep -i "Signature Algorithm" | head -1 || true)
    case "$sig" in
      *sha512*) echo "sha512" ;;
      *sha384*) echo "sha384" ;;
      *) echo "sha256" ;;
    esac
  else
    echo "sha256"
  fi
}

pause() { read -r -p "Pulsa Enter para volver al menú..." _ || true; }

convertir_rsa_pkcs1() {
  local key_in="$1" key_out="$2"
  if ! openssl rsa -in "$key_in" -out "$key_out"; then
    rm -f "$key_out"
    echo "❌ No se pudo convertir. Verifica que sea una clave RSA válida y su contraseña, si tiene."
    return 1
  fi
  if [[ "$(head -n 1 "$key_out")" != "-----BEGIN RSA PRIVATE KEY-----" ]]; then
    rm -f "$key_out"
    echo "❌ OpenSSL no produjo una clave PKCS#1 (BEGIN RSA PRIVATE KEY)."
    return 1
  fi
  chmod 600 "$key_out"
}

# ---------- acciones ----------
accion_generar_ca() {
  echo
  echo "--- Generar CA autofirmada ---"
  local cn bits hash days key_out crt_out
  cn=$(ask "CN de la CA" "CA laboratorio VIGI")
  bits=$(ask "Bits RSA de la CA" "2048")
  hash=$(ask "Hash (sha256/sha384/sha512)" "sha256")
  days=$(ask "Días de validez" "2")
  key_out=$(ask "Archivo de clave privada" "ca.key")
  crt_out=$(ask "Archivo de certificado" "ca.crt")

  if [[ -f "$key_out" || -f "$crt_out" ]]; then
    if [[ "$(ask_yesno "Ya existen $key_out o $crt_out. ¿Sobrescribir?" "n")" != "s" ]]; then
      echo "Cancelado."; return
    fi
  fi

  openssl req -x509 -newkey "rsa:${bits}" -"${hash}" -nodes \
    -keyout "$key_out" -out "$crt_out" -days "$days" \
    -subj "/CN=${cn}" \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign'
  chmod 600 "$key_out"
  echo "✅ CA generada: $crt_out / $key_out"
}

accion_generar_csr() {
  echo
  echo "--- Generar clave + CSR del servidor ---"
  local cn bits key_out csr_out
  cn=$(ask "CN del servidor" "localhost")
  bits=$(ask "Bits RSA del servidor" "2048")
  key_out=$(ask "Archivo de clave privada del servidor" "server.key")
  csr_out=$(ask "Archivo CSR del servidor" "$(suggest_sibling "$key_out" ".csr")")

  if [[ -f "$key_out" || -f "$csr_out" ]]; then
    if [[ "$(ask_yesno "Ya existen $key_out o $csr_out. ¿Sobrescribir?" "n")" != "s" ]]; then
      echo "Cancelado."; return
    fi
  fi

  local pkcs1_out
  if [[ "$key_out" == *.key ]]; then
    pkcs1_out="${key_out%.key}.pkcs1.key"
  else
    pkcs1_out="${key_out}.pkcs1.key"
  fi
  if [[ -e "$pkcs1_out" ]] && [[ "$(ask_yesno "Ya existe $pkcs1_out. ¿Sobrescribir?" "n")" != "s" ]]; then
    echo "Cancelado."; return
  fi

  openssl req -new -newkey "rsa:${bits}" -nodes \
    -keyout "$key_out" -out "$csr_out" \
    -subj "/CN=${cn}"
  chmod 600 "$key_out"
  if ! convertir_rsa_pkcs1 "$key_out" "$pkcs1_out"; then
    echo "⚠️ CSR generado, pero no se pudo crear la copia PKCS#1."
    return
  fi
  echo "✅ CSR generado: $csr_out"
  echo "✅ Clave privada PKCS#1: $pkcs1_out"
}

accion_csr_clave_existente() {
  echo
  echo "--- Generar CSR reutilizando clave privada del servidor ---"
  local cn key_in csr_out
  cn=$(ask "CN del servidor" "localhost")
  key_in=$(ask "Archivo de clave privada existente" "server.key")
  csr_out=$(ask "Archivo CSR del servidor" "$(suggest_sibling "$key_in" ".csr")")

  [[ -f "$key_in" ]] || { echo "❌ No existe la clave: $key_in"; return; }
  if ! openssl pkey -in "$key_in" -noout >/dev/null 2>&1; then
    echo "❌ No se pudo leer la clave privada (puede requerir contraseña o no ser válida)."
    return
  fi
  if [[ -f "$csr_out" ]] && [[ "$(ask_yesno "Ya existe $csr_out. ¿Sobrescribir?" "n")" != "s" ]]; then
    echo "Cancelado."; return
  fi

  openssl req -new -key "$key_in" -out "$csr_out" -subj "/CN=${cn}"
  echo "✅ CSR generado con la clave existente: $csr_out"
  echo "ℹ️ La clave privada no fue modificada. Protege y conserva ese archivo."
}

accion_generar_pin() {
  echo
  echo "--- Calcular pinning SHA-256 de la clave pública (SPKI) ---"
  local crt pin
  crt=$(ask "Certificado del servidor" "servidor.crt")
  [[ -f "$crt" ]] || { echo "❌ No existe $crt"; return; }
  if ! pin=$(openssl x509 -in "$crt" -pubkey -noout 2>/dev/null \
      | openssl pkey -pubin -outform DER 2>/dev/null \
      | openssl dgst -sha256 -binary 2>/dev/null \
      | openssl base64 -A); then
    echo "❌ No se pudo calcular el pin. Verifica que el certificado sea válido."
    return
  fi
  [[ -n "$pin" ]] || { echo "❌ No se pudo calcular el pin."; return; }
  echo "Pin SPKI: sha256/$pin"
}

accion_inspeccionar_servidor() {
  echo
  echo "--- Revisar certificados presentados por un servidor ---"
  local host port output cert s_client_status
  host=$(ask "Hostname (servername/SNI)" "localhost")
  port=$(ask "Puerto" "443")
  echo "Conectando a ${host}:${port} con SNI ${host}..."
  output=$(mktemp) || { echo "❌ No se pudo crear archivo temporal."; return; }
  cert=$(mktemp) || { rm -f "$output"; echo "❌ No se pudo crear archivo temporal."; return; }
  if openssl s_client -showcerts -connect "${host}:${port}" -servername "$host" \
      </dev/null >"$output" 2>&1; then
    s_client_status=0
  else
    s_client_status=$?
  fi
  cat "$output"
  echo
  if (( s_client_status != 0 )); then
    echo "⚠️ openssl s_client terminó con código ${s_client_status}; se inspeccionará el certificado recibido, si lo hay."
  fi
  echo "--- Detalle legible del certificado hoja (incluye SAN) ---"
  awk '/-----BEGIN CERTIFICATE-----/{n++; if(n==1) p=1} p{print} /-----END CERTIFICATE-----/{if(p) exit}' "$output" > "$cert"
  if [[ -s "$cert" ]]; then
    local cert_text
    if ! openssl x509 -in "$cert" -noout -subject -issuer -dates; then
      echo "❌ Se recibió un bloque PEM, pero OpenSSL no pudo interpretarlo como certificado."
    elif cert_text=$(openssl x509 -in "$cert" -noout -text 2>/dev/null); then
      printf '%s\n' "$cert_text" | awk '
        /X509v3 Subject Alternative Name/ { print; found=1; next }
        found && /^[[:space:]]/ { print; exit }
        END { if (!found) print "X509v3 Subject Alternative Name: (no presente)" }
      '
    else
      echo "❌ No se pudo leer el contenido del certificado para buscar el SAN."
    fi
  else
    echo "❌ No se encontró certificado PEM en la respuesta del servidor."
  fi
  rm -f "$output" "$cert"
}

accion_crear_ext() {
  echo
  echo "--- Crear archivo de extensiones del servidor ---"
  local ext_out san eku
  ext_out=$(ask "Archivo de extensiones" "server.ext")
  san=$(ask "subjectAltName" "DNS:localhost")
  eku=$(ask "extendedKeyUsage" "serverAuth")

  if [[ -f "$ext_out" ]]; then
    if [[ "$(ask_yesno "Ya existe $ext_out. ¿Sobrescribir?" "n")" != "s" ]]; then
      echo "Cancelado."; return
    fi
  fi

  cat > "$ext_out" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=${eku}
subjectAltName=${san}
EXT
  echo "✅ Extensiones escritas: $ext_out"
}

accion_firmar_csr() {
  echo
  echo "--- Firmar CSR con la CA ---"
  local ca_crt ca_key csr crt ext days hash
  ca_crt=$(ask "Certificado de la CA" "ca.crt")
  ca_key=$(ask "Clave privada de la CA" "ca.key")
  csr=$(ask "CSR del servidor" "server.csr")
  ext=$(ask "Archivo de extensiones" "$(suggest_sibling "$csr" ".ext")")
  crt=$(ask "Certificado de salida" "$(suggest_sibling "$csr" ".crt")")
  days=$(ask "Días de validez" "2")
  hash=$(detect_hash)

  for f in "$ca_crt" "$ca_key" "$csr" "$ext"; do
    [[ -f "$f" ]] || { echo "❌ Falta el archivo: $f"; return; }
  done

  openssl x509 -req -in "$csr" -CA "$ca_crt" -CAkey "$ca_key" \
    -CAcreateserial -out "$crt" -days "$days" -"${hash}" \
    -extfile "$ext"
  echo "✅ Certificado firmado: $crt"
}

accion_verificar() {
  echo
  echo "--- Verificar cadena CA → servidor ---"
  local ca_crt crt
  ca_crt=$(ask "Certificado de la CA" "ca.crt")
  crt=$(ask "Certificado del servidor" "servidor.crt")
  [[ -f "$ca_crt" && -f "$crt" ]] || { echo "❌ Faltan archivos."; return; }
  openssl verify -CAfile "$ca_crt" "$crt"
}

accion_listar() {
  echo
  echo "--- Listar detalle de un certificado ---"
  local crt
  crt=$(ask "Certificado a inspeccionar" "servidor.crt")
  [[ -f "$crt" ]] || { echo "❌ No existe $crt"; return; }
  openssl x509 -in "$crt" -noout -text
}

accion_csr_detalle() {
  echo
  echo "--- Detalle de un CSR ---"
  local csr
  csr=$(ask "CSR a inspeccionar" "servidor.csr")
  [[ -f "$csr" ]] || { echo "❌ No existe $csr"; return; }
  openssl req -in "$csr" -noout -text
}

accion_crear_truststore() {
  echo
  echo "--- Crear/actualizar truststore PKCS12 ---"
  need_keytool
  local ca_crt ts alias pass
  ca_crt=$(ask "Certificado de la CA a importar" "ca.crt")
  ts=$(ask "Archivo truststore" "$(suggest_sibling "$ca_crt" ".p12")")
  alias=$(ask "Alias" "ca-laboratorio")
  pass=$(ask "Password del truststore" "laboratorio")
  [[ -f "$ca_crt" ]] || { echo "❌ No existe $ca_crt"; return; }

  # -noprompt solo funciona si el alias no existe; si existe, keytool falla.
  # Detectamos si el alias ya está para decidir si borrar o añadir.
  if [[ -f "$ts" ]] && keytool -list -keystore "$ts" -storetype PKCS12 -storepass "$pass" -alias "$alias" >/dev/null 2>&1; then
    if [[ "$(ask_yesno "El alias '$alias' ya existe en $ts. ¿Reemplazar?" "s")" == "s" ]]; then
      keytool -delete -alias "$alias" -keystore "$ts" -storetype PKCS12 -storepass "$pass"
    else
      echo "Cancelado."; return
    fi
  fi

  keytool -importcert -noprompt -alias "$alias" \
    -file "$ca_crt" -keystore "$ts" -storetype PKCS12 \
    -storepass "$pass"
  echo "✅ Truststore listo: $ts"
}

accion_clave_pkcs1() {
  echo
  echo "--- Convertir clave RSA a PKCS#1 para KeyStore Explorer ---"
  local key_in key_out
  key_in=$(ask "Clave privada RSA de entrada" "server.key")
  key_out=$(ask "Archivo PKCS#1 de salida" "$(suggest_sibling "$key_in" ".pkcs1.key")")
  [[ -f "$key_in" ]] || { echo "❌ No existe la clave: $key_in"; return; }
  if [[ "$key_in" == "$key_out" ]]; then
    echo "❌ Usa un archivo de salida distinto para conservar la clave original."
    return
  fi
  if [[ -e "$key_out" ]] && [[ "$(ask_yesno "Ya existe $key_out. ¿Sobrescribir?" "n")" != "s" ]]; then
    echo "Cancelado."; return
  fi
  convertir_rsa_pkcs1 "$key_in" "$key_out" || return
  echo "✅ Clave compatible generada: $key_out (PKCS#1, BEGIN RSA PRIVATE KEY)"
}

accion_crear_truststore_vacio() {
  echo
  echo "--- Crear truststore PKCS12 vacío ---"
  need_keytool
  local ts pass tmpdir temp_alias
  ts=$(ask "Archivo truststore" "truststore-vacio.p12")
  pass=$(ask "Password del truststore" "laboratorio")
  [[ -n "$pass" ]] || { echo "❌ La contraseña no puede estar vacía."; return; }
  if [[ -e "$ts" ]] && [[ "$(ask_yesno "Ya existe $ts. ¿Sobrescribir?" "n")" != "s" ]]; then
    echo "Cancelado."; return
  fi
  tmpdir=$(mktemp -d) || { echo "❌ No se pudo crear un directorio temporal."; return; }
  temp_alias="__temporal_vacio__"
  # keytool crea primero el almacén con una entrada; al eliminarla queda un PKCS12 válido y vacío.
  if keytool -genkeypair -noprompt -alias "$temp_alias" -keyalg RSA -keysize 2048 \
      -dname "CN=Temporal" -validity 1 -keystore "$tmpdir/empty.p12" \
      -storetype PKCS12 -storepass "$pass" -keypass "$pass" >/dev/null 2>&1 &&
     keytool -delete -alias "$temp_alias" -keystore "$tmpdir/empty.p12" \
      -storetype PKCS12 -storepass "$pass" >/dev/null 2>&1; then
    mv -f "$tmpdir/empty.p12" "$ts"
    echo "✅ Truststore vacío creado: $ts"
  else
    echo "❌ keytool no pudo crear el truststore vacío."
    rm -f "$tmpdir/empty.p12"
  fi
  rmdir "$tmpdir" 2>/dev/null || true
}

accion_listar_truststore() {
  echo
  echo "--- Ver contenido del truststore PKCS12 ---"
  need_keytool
  local ts pass
  ts=$(ask "Archivo truststore" "truststore.p12")
  pass=$(ask "Password del truststore" "laboratorio")
  [[ -f "$ts" ]] || { echo "❌ No existe $ts"; return; }
  keytool -list -v -keystore "$ts" -storetype PKCS12 -storepass "$pass"
}

accion_flujo_completo() {
  echo
  echo ">>> Flujo completo: CA + CSR + EXT + Firma + Verificación"
  accion_generar_ca
  accion_generar_csr
  accion_crear_ext
  accion_firmar_csr
  accion_verificar
  echo "🎉 Flujo completo terminado."
}

# ---------- menú ----------
need_openssl
echo "--- Compatibilidad criptográfica ---"
openssl_compatibilidad
while true; do
  echo
  echo "===== Laboratorio TLS ====="
  echo "Directorio actual: $(pwd)"
  echo "Versión TLS: $(openssl version)"
  echo
  echo " 1) Generar CA autofirmada"
  echo " 2) Generar clave + CSR del servidor"
  echo " 3) Crear archivo de extensiones del servidor"
  echo " 4) Firmar CSR con la CA"
  echo " 5) Verificar cadena (CA → servidor)"
  echo " 6) Listar detalle de un certificado"
  echo " 7) Crear/actualizar truststore PKCS12"
  echo " 8) Ver contenido del truststore PKCS12"
  echo " 9) Detalle de un CSR"
  echo "10) Flujo completo (1→2→3→4→5)"
  echo "11) Generar CSR reutilizando clave privada existente"
  echo "12) Calcular pinning SHA-256 desde un certificado"
  echo "13) Revisar certificados presentados por un servername"
  echo "14) Convertir clave RSA a PKCS#1 (KeyStore Explorer)"
  echo "15) Crear truststore PKCS12 vacío"
  echo " 0) Salir"
  echo
  echo " Verificar SANs de un crt : openssl x509 -in servidor.crt -noout -ext subjectAltName"
  echo
  read -r -p "Elige una opción: " opt || true
  case "${opt:-}" in
    1) accion_generar_ca; pause ;;
    2) accion_generar_csr; pause ;;
    3) accion_crear_ext; pause ;;
    4) accion_firmar_csr; pause ;;
    5) accion_verificar; pause ;;
    6) accion_listar; pause ;;
    7) accion_crear_truststore; pause ;;
    8) accion_listar_truststore; pause ;;
    9) accion_csr_detalle; pause ;;
    10) accion_flujo_completo; pause ;;
    11) accion_csr_clave_existente; pause ;;
    12) accion_generar_pin; pause ;;
    13) accion_inspeccionar_servidor; pause ;;
    14) accion_clave_pkcs1; pause ;;
    15) accion_crear_truststore_vacio; pause ;;
    0) echo "Adiós."; exit 0 ;;
    *) echo "Opción inválida." ;;
  esac
done
