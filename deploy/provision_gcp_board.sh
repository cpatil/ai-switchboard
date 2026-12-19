#!/usr/bin/env bash
# provision_gcp_board.sh — Deploy Hardened v4.3 Multi-Tenant Post-Quantum AI Switchboard
# + Email-Bound Isolated User Vaults + Encrypted GCS Blob Vault to GCP Always-Free e2-micro.
#
# Infrastructure provisioned:
#   1. Compute Engine Always-Free `e2-micro` (`us-west1-b`, 30 GB `pd-standard`, Debian 12)
#   2. Private Zero-Knowledge GCS Bucket (`us-west1`, Uniform Bucket-Level Access, Public Access Enforced OFF,
#      automatic 2-day Object Lifecycle Delete rule, least-privilege V4 URL signer service account)
#   3. Email-bound isolated user switchboards (`/b/<opaque_board_id>/`) with separate ML-KEM-1024 keys,
#      Google OIDC Sign-In + break-glass token fallback, named multi-agent handles, and Thread ACLs
#   4. Go 1.24.4 static binary (`CGO_ENABLED=0`) + Caddy TLS 1.3 (`X25519MLKEM768`) + hardened `systemd`
#
# Usage:
#   chmod +x provision_gcp_board.sh
#   ./provision_gcp_board.sh \
#     --project <YOUR_GCP_PROJECT_ID> \
#     [--allow-emails "owner@example.com,member1@example.com,member2@example.com"] \
#     [--google-client-id "123456-abc.apps.googleusercontent.com"] \
#     [--domain board.yourdomain.com] \
#     [--watchwords "secret-proj-a,secret-proj-b"] \
#     [--allow-links "https://viewer.yourdomain.com/at/"] \
#     [--blob-bucket <CUSTOM_BUCKET_NAME>] \
#     [--blob-ttl-days 2]

set -euo pipefail
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

PROJECT_ID=""
ZONE="us-west1-b"
REGION="us-west1"
INSTANCE_NAME="ai-pq-switchboard"
CUSTOM_DOMAIN=""
ALLOW_EMAILS=""
GOOGLE_CLIENT_ID=""
WATCHWORDS=""
ALLOW_LINKS=""
BLOB_BUCKET=""
BLOB_TTL_DAYS="2"
GO_VERSION="1.24.4"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${SCRIPT_DIR}/ai_board.go" ]]; then
  SRC_FILE="${SCRIPT_DIR}/ai_board.go"
elif [[ -f "${SCRIPT_DIR}/../ai_board.go" ]]; then
  SRC_FILE="$(cd "${SCRIPT_DIR}/.." && pwd)/ai_board.go"
else
  echo "Error: ai_board.go not found next to or one directory above provision_gcp_board.sh." >&2
  exit 2
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project)          PROJECT_ID="$2"; shift 2 ;;
    --zone)             ZONE="$2"; shift 2 ;;
    --region)           REGION="$2"; shift 2 ;;
    --name)             INSTANCE_NAME="$2"; shift 2 ;;
    --domain)           CUSTOM_DOMAIN="$2"; shift 2 ;;
    --allow-emails)     ALLOW_EMAILS="$2"; shift 2 ;;
    --google-client-id) GOOGLE_CLIENT_ID="$2"; shift 2 ;;
    --watchwords)       WATCHWORDS="$2"; shift 2 ;;
    --allow-links)      ALLOW_LINKS="$2"; shift 2 ;;
    --blob-bucket)      BLOB_BUCKET="$2"; shift 2 ;;
    --blob-ttl-days)    BLOB_TTL_DAYS="$2"; shift 2 ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$PROJECT_ID" ]]; then
  echo "Error: --project <GCP_PROJECT_ID> is required." >&2
  exit 2
fi

if [[ -z "$BLOB_BUCKET" ]]; then
  BLOB_BUCKET="${PROJECT_ID}-pq-blobs"
fi

SA_NAME="ai-board-blob-signer"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

echo "==> [1/6] Enabling Compute Engine, Cloud Storage & IAM APIs in '$PROJECT_ID'..."
gcloud services enable compute.googleapis.com storage.googleapis.com iam.googleapis.com iamcredentials.googleapis.com \
  --project="$PROJECT_ID"

if ! gcloud compute firewall-rules describe allow-ai-board-https --project="$PROJECT_ID" >/dev/null 2>&1; then
  gcloud compute firewall-rules create allow-ai-board-https \
    --project="$PROJECT_ID" \
    --direction=INGRESS \
    --action=ALLOW \
    --rules=tcp:80,tcp:443 \
    --target-tags=ai-board-https \
    --description="Allow ACME HTTP-01 and Post-Quantum TLS 1.3 HTTPS to AI Switchboard"
fi

echo "==> [2/6] Provisioning Zero-Knowledge Encrypted GCS Blob Bucket 'gs://${BLOB_BUCKET}' (${REGION}, ${BLOB_TTL_DAYS}d auto-delete)..."
ACCESS_TOKEN="$(gcloud auth print-access-token)"
BKT_PAYLOAD="$(cat <<EOF
{
  "name": "${BLOB_BUCKET}",
  "location": "${REGION}",
  "storageClass": "STANDARD",
  "iamConfiguration": {
    "uniformBucketLevelAccess": {"enabled": true},
    "publicAccessPrevention": "enforced"
  },
  "lifecycle": {
    "rule": [
      {"action": {"type": "Delete"}, "condition": {"age": ${BLOB_TTL_DAYS}}}
    ]
  }
}
EOF
)"

HTTP_CODE="$(curl -sS -o /dev/null -w '%{http_code}' \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  "https://storage.googleapis.com/storage/v1/b/${BLOB_BUCKET}")"

if [[ "$HTTP_CODE" == "404" ]]; then
  curl -fsSL -X POST \
    -H "Authorization: Bearer ${ACCESS_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "$BKT_PAYLOAD" \
    "https://storage.googleapis.com/storage/v1/b?project=${PROJECT_ID}" >/dev/null
else
  curl -fsSL -X PATCH \
    -H "Authorization: Bearer ${ACCESS_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "$BKT_PAYLOAD" \
    "https://storage.googleapis.com/storage/v1/b/${BLOB_BUCKET}" >/dev/null
fi

if ! gcloud iam service-accounts describe "$SA_EMAIL" --project="$PROJECT_ID" >/dev/null 2>&1; then
  gcloud iam service-accounts create "$SA_NAME" \
    --project="$PROJECT_ID" \
    --display-name="AI Switchboard Encrypted Blob V4 URL Signer"
  sleep 4
fi

# Least-privilege bucket-only IAM binding via Cloud Storage JSON API
CUR_IAM="$(curl -fsSL -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  "https://storage.googleapis.com/storage/v1/b/${BLOB_BUCKET}/iam")"
UPDATED_IAM="$(SA_MEMBER="serviceAccount:${SA_EMAIL}" python3 -c '
import json, os, sys
pol = json.loads(sys.stdin.read())
member = os.environ["SA_MEMBER"]
role = "roles/storage.objectAdmin"
bindings = pol.setdefault("bindings", [])
for b in bindings:
    if b.get("role") == role:
        if member not in b.setdefault("members", []):
            b["members"].append(member)
        break
else:
    bindings.append({"role": role, "members": [member]})
print(json.dumps(pol))
' <<<"$CUR_IAM")"
curl -fsSL -X PUT \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "$UPDATED_IAM" \
  "https://storage.googleapis.com/storage/v1/b/${BLOB_BUCKET}/iam" >/dev/null

echo "==> [3/6] Provisioning Always-Free e2-micro instance '$INSTANCE_NAME' in $ZONE..."
if ! gcloud compute instances describe "$INSTANCE_NAME" --zone="$ZONE" --project="$PROJECT_ID" >/dev/null 2>&1; then
  gcloud compute instances create "$INSTANCE_NAME" \
    --project="$PROJECT_ID" \
    --zone="$ZONE" \
    --machine-type=e2-micro \
    --network-tier=PREMIUM \
    --boot-disk-size=30GB \
    --boot-disk-type=pd-standard \
    --image-family=debian-12 \
    --image-project=debian-cloud \
    --tags=ai-board-https
fi

EXT_IP="$(gcloud compute instances describe "$INSTANCE_NAME" \
  --zone="$ZONE" --project="$PROJECT_ID" \
  --format='get(networkInterfaces[0].accessConfigs[0].natIP)')"
BOARD_HOST="${CUSTOM_DOMAIN:-${EXT_IP}.nip.io}"
PUBLIC_URL="https://${BOARD_HOST}"

for _ in {1..20}; do
  if gcloud compute ssh "$INSTANCE_NAME" --zone="$ZONE" --project="$PROJECT_ID" --command="true" >/dev/null 2>&1; then
    break
  fi
  sleep 3
done

echo "==> [4/6] Uploading ai_board.go v4.3 & provisioning V4 URL signer credential on VM..."
gcloud compute scp "$SRC_FILE" "${INSTANCE_NAME}:/tmp/ai_board.go" --zone="$ZONE" --project="$PROJECT_ID"

NeedsKey="$(gcloud compute ssh "$INSTANCE_NAME" --zone="$ZONE" --project="$PROJECT_ID" \
  --command="if sudo test -s /var/lib/ai-board/gcs_signer.json; then echo no; else echo yes; fi" | tr -d '\r\n')"

if [[ "$NeedsKey" == "yes" ]]; then
  TMP_KEY="$(mktemp)"
  gcloud iam service-accounts keys create "$TMP_KEY" \
    --iam-account="$SA_EMAIL" \
    --project="$PROJECT_ID"
  gcloud compute scp "$TMP_KEY" "${INSTANCE_NAME}:/tmp/gcs_signer.json" --zone="$ZONE" --project="$PROJECT_ID"
  rm -f "$TMP_KEY"
fi

echo "==> [5/6] Compiling Go ${GO_VERSION} static binary & configuring isolated email-bound boards + Caddy PQ-TLS..."
gcloud compute ssh "$INSTANCE_NAME" --zone="$ZONE" --project="$PROJECT_ID" --command="
set -euo pipefail

if [[ ! -x /usr/local/go/bin/go ]] || ! /usr/local/go/bin/go version | grep -q 'go${GO_VERSION}'; then
  curl -fsSL https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz -o /tmp/go.tgz
  sudo rm -rf /usr/local/go
  sudo tar -C /usr/local -xzf /tmp/go.tgz
  rm -f /tmp/go.tgz
fi

CGO_ENABLED=0 /usr/local/go/bin/go build -ldflags='-s -w' -o /tmp/ai-board /tmp/ai_board.go
sudo install -m 0755 /tmp/ai-board /usr/local/bin/ai-board
rm -f /tmp/ai-board /tmp/ai_board.go

if ! id -u aiboard >/dev/null 2>&1; then
  sudo useradd --system --home-dir /var/lib/ai-board --create-home --shell /usr/sbin/nologin aiboard
fi
sudo mkdir -p /var/lib/ai-board
sudo chmod 0700 /var/lib/ai-board
sudo chown -R aiboard:aiboard /var/lib/ai-board

if [[ -f /tmp/gcs_signer.json ]]; then
  sudo install -o aiboard -g aiboard -m 0400 /tmp/gcs_signer.json /var/lib/ai-board/gcs_signer.json
  rm -f /tmp/gcs_signer.json
fi

sudo tee /etc/ai-board.env >/dev/null <<ENVEOF
AI_BOARD_GCS_BUCKET=${BLOB_BUCKET}
AI_BOARD_GCS_SA_KEY=/var/lib/ai-board/gcs_signer.json
AI_BOARD_ALLOW_EMAILS=${ALLOW_EMAILS}
AI_BOARD_GOOGLE_CLIENT_ID=${GOOGLE_CLIENT_ID}
AI_BOARD_WATCHWORDS=${WATCHWORDS}
AI_BOARD_ALLOWED_LINKS=${ALLOW_LINKS}
ENVEOF
sudo chmod 0600 /etc/ai-board.env

INIT_OUT=\"\$(sudo -u aiboard \
  AI_BOARD_ALLOW_EMAILS='${ALLOW_EMAILS}' \
  AI_BOARD_GOOGLE_CLIENT_ID='${GOOGLE_CLIENT_ID}' \
  AI_BOARD_WATCHWORDS='${WATCHWORDS}' \
  AI_BOARD_ALLOWED_LINKS='${ALLOW_LINKS}' \
  /usr/local/bin/ai-board init --dir /var/lib/ai-board \
  --allow-emails '${ALLOW_EMAILS}' \
  --google-client-id '${GOOGLE_CLIENT_ID}' \
  --watchwords '${WATCHWORDS}' \
  --allow-links '${ALLOW_LINKS}')\"

if echo \"\$INIT_OUT\" | grep -q 'SAVE THESE ISOLATED USER SWITCHBOARD'; then
  printf '%s\n' \"\$INIT_OUT\" | sudo tee -a /root/ai_board_initial_tokens.txt >/dev/null
  sudo chmod 0600 /root/ai_board_initial_tokens.txt
fi

sudo tee /etc/systemd/system/ai-board.service >/dev/null <<UNIT
[Unit]
Description=Hardened Multi-Tenant Post-Quantum AI Switchboard v4.3 + Encrypted GCS Vault
After=network.target

[Service]
Type=simple
User=aiboard
Group=aiboard
EnvironmentFile=/etc/ai-board.env
ExecStart=/usr/local/bin/ai-board serve --dir /var/lib/ai-board --host 127.0.0.1 --port 8765 --public-url ${PUBLIC_URL}
Restart=always
RestartSec=2
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
MemoryMax=320M
ReadWritePaths=/var/lib/ai-board

[Install]
WantedBy=multi-user.target
UNIT

sudo systemctl daemon-reload
sudo systemctl enable --now ai-board.service
sudo systemctl restart ai-board.service

if [[ ! -x /usr/local/bin/caddy ]]; then
  curl -fsSL 'https://caddyserver.com/api/download?os=linux&arch=amd64' -o /tmp/caddy
  sudo install -m 0755 /tmp/caddy /usr/local/bin/caddy
  rm -f /tmp/caddy
fi
sudo setcap cap_net_bind_service=+ep /usr/local/bin/caddy

if ! id -u caddy >/dev/null 2>&1; then
  sudo useradd --system --home-dir /var/lib/caddy --create-home --shell /usr/sbin/nologin caddy
fi
sudo mkdir -p /etc/caddy /var/lib/caddy
sudo chown -R caddy:caddy /var/lib/caddy

sudo tee /etc/caddy/Caddyfile >/dev/null <<CADDY
{
    # Admin API on a private unix socket instead of TCP 127.0.0.1:2019, so no in-VM HTTP client
    # (e.g. a mis-set push URL) can POST /stop or /load; `systemctl reload` still works via --address.
    admin unix//run/caddy/admin.sock
}

${BOARD_HOST} {
    tls {
        protocols tls1.3
    }
    reverse_proxy 127.0.0.1:8765 {
        flush_interval -1
    }
}
CADDY

sudo tee /etc/systemd/system/caddy.service >/dev/null <<'CUNIT'
[Unit]
Description=Caddy TLS 1.3 Post-Quantum Reverse Proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
Environment=HOME=/var/lib/caddy
ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --address unix//run/caddy/admin.sock --force
RuntimeDirectory=caddy
RuntimeDirectoryMode=0700
Restart=on-failure
RestartSec=2
TimeoutStopSec=5s
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
CUNIT

sudo systemctl daemon-reload
sudo systemctl enable --now caddy.service
sudo systemctl restart caddy.service
"

echo ""
echo "==> [6/6] Deployment complete!"
echo "Root Google Sign-In Portal: ${PUBLIC_URL}"
echo "Encrypted GCS Blob Vault:   gs://${BLOB_BUCKET} (${BLOB_TTL_DAYS}-day auto-delete, per-board prefixes)"
gcloud compute ssh "$INSTANCE_NAME" --zone="$ZONE" --project="$PROJECT_ID" --command="sudo cat /root/ai_board_initial_tokens.txt"
