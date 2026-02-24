#!/usr/bin/env bash
# =============================================================
#  DNAT Relay + Hardening Setup (Ubuntu 24.04)
#  Backend: nftables
#  Features: валидация, автоопределение интерфейса, ip_forward,
#            systemd-юнит, journald лимит, uninstall режим
# =============================================================
set -euo pipefail

# ─── Цвета ────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()    { echo -e "${GREEN}[+]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
error()   { echo -e "${RED}[✗]${NC} $*" >&2; exit 1; }

# ─── Root check ───────────────────────────────────────────────
[[ $EUID -ne 0 ]] && error "Запустите скрипт от root (sudo)"

# ─── Зависимости ──────────────────────────────────────────────
for cmd in nft sysctl systemctl ip; do
  command -v "$cmd" &>/dev/null || error "Не найден: $cmd. Установите пакет nftables"
done

# ─── Файлы ────────────────────────────────────────────────────
SYSCTL_FILE="/etc/sysctl.d/99-dnat-forwarder.conf"
NFT_CONF="/etc/nftables.d/dnat-relay.nft"
NFT_MAIN="/etc/nftables.conf"
APPLY_SCRIPT="/usr/local/sbin/dnat-relay-apply.sh"
UNIT_FILE="/etc/systemd/system/dnat-relay.service"
JOURNALD_CONF="/etc/systemd/journald.conf.d/dnat-relay.conf"

# =============================================================
# ─── Режим UNINSTALL ─────────────────────────────────────────
# =============================================================
if [[ "${1:-}" == "--uninstall" ]]; then
  echo "=== DNAT Relay — Удаление ==="
  echo
  read -rp "Удалить всё? Это остановит relay и сотрёт все файлы. (y/n): " CONFIRM
  [[ "$CONFIRM" != "y" ]] && echo "Отменено." && exit 0

  systemctl stop dnat-relay.service 2>/dev/null && info "Сервис остановлен" || true
  systemctl disable dnat-relay.service 2>/dev/null || true

  rm -f "$UNIT_FILE"      && info "Удалён: $UNIT_FILE"
  rm -f "$APPLY_SCRIPT"   && info "Удалён: $APPLY_SCRIPT"
  rm -f "$NFT_CONF"       && info "Удалён: $NFT_CONF"
  rm -f "$SYSCTL_FILE"    && info "Удалён: $SYSCTL_FILE"
  rm -f "$JOURNALD_CONF"  && info "Удалён: $JOURNALD_CONF"

  # Убираем include из nftables.conf
  sed -i '/dnat-relay.nft/d' "$NFT_MAIN" 2>/dev/null || true

  # Сбрасываем правила nftables
  nft flush ruleset
  systemctl enable --now nftables.service 2>/dev/null || true

  systemctl daemon-reload
  systemctl restart systemd-journald 2>/dev/null || true

  echo
  info "Удаление завершено. Relay отключён."
  exit 0
fi

# =============================================================
# ─── Установка / обновление ───────────────────────────────────
# =============================================================
echo "=== DNAT Relay + Hardening Setup (nftables) ==="
echo

# ─── Функции валидации ────────────────────────────────────────
validate_ip() {
  local ip="$1"
  local IFS='.'
  read -r -a octets <<< "$ip"
  [[ ${#octets[@]} -eq 4 ]] || return 1
  for octet in "${octets[@]}"; do
    [[ "$octet" =~ ^[0-9]+$ ]]       || return 1
    (( octet >= 0 && octet <= 255 )) || return 1
  done
}

validate_port() {
  local port="$1"
  [[ "$port" =~ ^[0-9]+$ ]]          || return 1
  (( port >= 1 && port <= 65535 ))   || return 1
}

validate_iface() {
  ip link show "$1" &>/dev/null
}

# ─── Показываем текущие параметры если уже настроено ─────────
if [[ -f "$NFT_CONF" ]]; then
  warn "Обнаружена существующая конфигурация:"
  grep "^#.*WAN=\|^#.*TARGET=\|^#.*LISTEN=" "$NFT_CONF" 2>/dev/null | sed 's/^#/   /' || true
  echo
fi

# ─── Автоопределение WAN интерфейса ──────────────────────────
AUTO_IF=$(ip route get 8.8.8.8 2>/dev/null | awk '{print $5; exit}' || true)
IFACE_PROMPT="Enter WAN interface"
[[ -n "$AUTO_IF" ]] && IFACE_PROMPT="Enter WAN interface [detected: $AUTO_IF]"

read -rp "$IFACE_PROMPT: " WAN_IF
WAN_IF="${WAN_IF:-$AUTO_IF}"
[[ -z "$WAN_IF" ]] && error "Не удалось определить интерфейс — введите вручную"
validate_iface "$WAN_IF" || error "Интерфейс '$WAN_IF' не найден"

# ─── Остальные параметры ─────────────────────────────────────
read -rp "Enter target server IP: " TARGET_IP
validate_ip "$TARGET_IP" || error "Некорректный IP: '$TARGET_IP'"

for RESERVED in "0.0.0.0" "255.255.255.255" "127.0.0.1"; do
  [[ "$TARGET_IP" == "$RESERVED" ]] && error "Недопустимый target IP: $TARGET_IP"
done

read -rp "Enter target server UDP port: " TARGET_PORT
validate_port "$TARGET_PORT" || error "Некорректный порт: '$TARGET_PORT'"

read -rp "Enter listen UDP port on this server [default: $TARGET_PORT]: " LISTEN_PORT
LISTEN_PORT="${LISTEN_PORT:-$TARGET_PORT}"
validate_port "$LISTEN_PORT" || error "Некорректный порт: '$LISTEN_PORT'"

# ─── Подтверждение ───────────────────────────────────────────
echo
info "Параметры:"
echo "    WAN_IF      = $WAN_IF"
echo "    TARGET_IP   = $TARGET_IP"
echo "    TARGET_PORT = $TARGET_PORT"
echo "    LISTEN_PORT = $LISTEN_PORT"
echo
read -rp "Применить? (y/n): " CONFIRM
[[ "$CONFIRM" != "y" ]] && echo "Отменено." && exit 0
echo

# ─── 1. ip_forward + conntrack ───────────────────────────────
info "Настройка sysctl..."

cat > "$SYSCTL_FILE" <<EOF
# DNAT relay — управление пакетами
net.ipv4.ip_forward = 1

# Conntrack tuning для UDP
net.netfilter.nf_conntrack_udp_timeout = 30
net.netfilter.nf_conntrack_udp_timeout_stream = 120
EOF

sysctl -p "$SYSCTL_FILE" >/dev/null
info "ip_forward включён, conntrack настроен"

# ─── 2. Лимит journald ───────────────────────────────────────
info "Настройка journald..."
mkdir -p /etc/systemd/journald.conf.d

cat > "$JOURNALD_CONF" <<EOF
# Лимит логов
[Journal]
SystemMaxUse=200M
SystemKeepFree=500M
MaxRetentionSec=30day
EOF

systemctl restart systemd-journald
info "journald: лимит 200M, хранение 30 дней"

# ─── 3. nftables ruleset ─────────────────────────────────────
mkdir -p /etc/nftables.d
info "Создание nftables конфигурации: $NFT_CONF"

cat > "$NFT_CONF" <<EOF
# DNAT Relay + Hardening
# Сгенерировано: $(date)
# WAN=$WAN_IF  TARGET=$TARGET_IP:$TARGET_PORT  LISTEN=$LISTEN_PORT

table inet filter {

  chain input {
    type filter hook input priority 0; policy drop;

    # Разрешаем established/related
    ct state established,related accept

    # SSH — разрешаем (loopback тоже)
    iif lo accept
    tcp dport 22 ct state new accept

    # UDP relay порт — пропускаем (DNAT уже переписал dst)
    udp dport $LISTEN_PORT accept
  }

  chain forward {
    type filter hook forward priority 0; policy drop;

    ct state established,related accept
    ip protocol udp ip daddr $TARGET_IP udp dport $TARGET_PORT ct state new accept
  }

  chain output {
    type filter hook output priority 0; policy accept;
  }
}

table ip nat {

  chain prerouting {
    type nat hook prerouting priority -100;

    meta iifname "$WAN_IF" udp dport $LISTEN_PORT dnat to $TARGET_IP:$TARGET_PORT
  }

  chain postrouting {
    type nat hook postrouting priority 100;

    ip protocol udp ip daddr $TARGET_IP udp dport $TARGET_PORT masquerade
  }
}
EOF

# Подключаем файл из основного nftables.conf если ещё не подключён
if ! grep -q "dnat-relay.nft" "$NFT_MAIN" 2>/dev/null; then
  echo "include \"/etc/nftables.d/dnat-relay.nft\"" >> "$NFT_MAIN"
fi

# Проверяем синтаксис
nft -c -f "$NFT_CONF" || error "Ошибка синтаксиса nftables конфигурации"
info "nftables конфигурация валидна"

# ─── 4. Применяем правила атомарно (без разрыва SSH) ─────────
systemctl stop dnat-relay.service 2>/dev/null || true

NFT_TMP=$(mktemp /tmp/dnat-relay-XXXXXX.nft)
{ echo "flush ruleset"; cat "$NFT_CONF"; } > "$NFT_TMP"
nft -f "$NFT_TMP"
rm -f "$NFT_TMP"
info "nftables правила применены (атомарно)"

# ─── 5. Включаем nftables.service ────────────────────────────
systemctl enable --now nftables.service
info "nftables.service включён и запущен"

# ─── 6. Создаём apply-скрипт (вызывается из systemd) ─────────
info "Создание apply-скрипта: $APPLY_SCRIPT"

cat > "$APPLY_SCRIPT" <<'SCRIPT'
#!/usr/bin/env bash
set -euo pipefail

SYSCTL_FILE="/etc/sysctl.d/99-dnat-forwarder.conf"
NFT_CONF="/etc/nftables.d/dnat-relay.nft"

sysctl -p "$SYSCTL_FILE" >/dev/null

nft -c -f "$NFT_CONF" || { echo "[✗] nftables syntax error"; exit 1; }
NFT_TMP=$(mktemp /tmp/dnat-relay-XXXXXX.nft)
{ echo "flush ruleset"; cat "$NFT_CONF"; } > "$NFT_TMP"
nft -f "$NFT_TMP"
rm -f "$NFT_TMP"

echo "[+] DNAT relay applied at $(date)"
SCRIPT

chmod 750 "$APPLY_SCRIPT"

# ─── 7. systemd unit ─────────────────────────────────────────
info "Создание systemd unit: $UNIT_FILE"

cat > "$UNIT_FILE" <<EOF
[Unit]
Description=DNAT Relay + Hardening (nftables)
Documentation=man:nft(8)
After=network-online.target nftables.service
Wants=network-online.target
BindsTo=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes

Environment=DNAT_WAN_IF=$WAN_IF
Environment=DNAT_TARGET_IP=$TARGET_IP
Environment=DNAT_TARGET_PORT=$TARGET_PORT
Environment=DNAT_LISTEN_PORT=$LISTEN_PORT

ExecStart=$APPLY_SCRIPT
ExecReload=$APPLY_SCRIPT

ExecStartPost=/bin/sh -c 'echo "[i] Active conntrack entries: \$(conntrack -L 2>/dev/null | wc -l)" || true'

PrivateTmp=yes
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/etc/sysctl.d /etc/nftables.d /run

TimeoutSec=30
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable dnat-relay.service
systemctl restart dnat-relay.service

echo
info "Готово!"
echo "    UDP $LISTEN_PORT → $TARGET_IP:$TARGET_PORT"
echo
echo "    Полезные команды:"
echo "      nft list ruleset                 — посмотреть правила"
echo "      nft list table ip nat            — только NAT"
echo "      conntrack -L | wc -l             — активные сессии"
echo "      journalctl -u dnat-relay -f      — логи сервиса"
echo "      systemctl status dnat-relay      — статус"
echo "      $0 --uninstall                   — удалить всё"