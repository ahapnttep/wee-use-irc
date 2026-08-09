#!/usr/bin/env bash
#
# wee-use-irc
# Minimal, auditable Freenode bootstrap for WeeChat 4.x+.
#
# This script:
#   - configures Freenode over TLS with certificate verification;
#   - generates a per-network TLS client certificate for CertFP;
#   - configures WeeChat through WeeChat's own command interface;
#   - never asks for or stores a NickServ password;
#   - never installs packages or invokes sudo;
#   - performs no IRC connection during setup;
#   - supports dry-run and an isolated WeeChat home for testing.
#
# TLS protects the connection between WeeChat and the IRC server.
# It does not provide end-to-end encryption between IRC users.

set -Eeuo pipefail
IFS=$'\n\t'
umask 077

readonly PROGRAM_NAME="${0##*/}"
readonly VERSION="0.1.0"

readonly SERVER_NAME="freenode"
readonly SERVER_HOST="irc.freenode.net"
readonly SERVER_PORT="6697"

readonly CERT_DIR_RELATIVE="tls"
readonly CERT_FILE_RELATIVE="${CERT_DIR_RELATIVE}/freenode.pem"
readonly CERT_VALID_DAYS="1096"

DRY_RUN=false
ASSUME_YES=false
FORCE_CERT=false
ENABLE_SASL_EXTERNAL=false
SHOW_FINGERPRINT=false

NICK=""
USERNAME=""
REALNAME=""
WEECHAT_HOME_OVERRIDE=""

WEECHAT_BIN=""
WEECHAT_CONFIG_DIR=""
CERT_PATH=""

# Print an informational message to stderr so stdout can remain scriptable.
log() {
    printf '[%s] %s\n' "$PROGRAM_NAME" "$*" >&2
}

# Print a warning without aborting execution.
warn() {
    printf '[%s] warning: %s\n' "$PROGRAM_NAME" "$*" >&2
}

# Print an error and terminate with a non-zero exit status.
die() {
    printf '[%s] error: %s\n' "$PROGRAM_NAME" "$*" >&2
    exit 1
}

# Display command-line usage and the security properties of the script.
usage() {
    cat <<EOF
Usage:
  $PROGRAM_NAME [options]

Initial setup:
  $PROGRAM_NAME
  $PROGRAM_NAME --nick <nick> [--username <user>] [--realname <name>]

After adding the generated certificate to NickServ:
  $PROGRAM_NAME --enable-sasl-external

Options:
  --nick <nick>              IRC nickname.
  --username <user>          IRC username/ident. Defaults to the nickname.
  --realname <name>          IRC real name. Defaults to the nickname.
  --weechat-home <path>      Force an isolated WeeChat home directory.
  --dry-run                  Show intended changes without writing anything.
  --yes                      Skip the final confirmation prompt.
  --force-cert               Replace an existing Freenode client certificate.
  --enable-sasl-external     Enable SASL EXTERNAL after CertFP registration.
  --show-fingerprint         Print the current client certificate fingerprints.
  -h, --help                 Show this help.
  -V, --version              Show version.

Security model:
  * No sudo.
  * No package installation.
  * No curl | sh or remote code execution.
  * No NickServ password is accepted by this script.
  * WeeChat configuration is changed through WeeChat commands, not sed/awk edits.
  * TLS server certificate verification is explicitly enabled.
  * Generated private key material is created with mode 0600.
  * Setup starts WeeChat with --no-connect, so no IRC connection is made.

Testing example:
  $PROGRAM_NAME --weechat-home /tmp/wee-use-irc-test --dry-run
EOF
}

# Require a command that the script depends on; dependencies are never installed automatically.
require_command() {
    local command_name="$1"

    command -v "$command_name" >/dev/null 2>&1 \
        || die "required command not found: $command_name"
}

# Return the installed WeeChat version using the available frontend.
get_weechat_version() {
    "$WEECHAT_BIN" --version 2>/dev/null | head -n 1
}

# Enforce the WeeChat 4.x+ configuration model used by this script.
check_weechat_version() {
    local version major

    version="$(get_weechat_version)"
    major="${version%%.*}"

    [[ "$major" =~ ^[0-9]+$ ]] \
        || die "unable to determine WeeChat version from: $version"

    (( major >= 4 )) \
        || die "WeeChat 4.0 or newer is required; found $version"
}

# Prefer the non-interactive WeeChat frontend when the package provides it.
select_weechat_binary() {
    if command -v weechat-headless >/dev/null 2>&1; then
        WEECHAT_BIN="$(command -v weechat-headless)"
        return
    fi

    if command -v weechat >/dev/null 2>&1; then
        WEECHAT_BIN="$(command -v weechat)"
        return
    fi

    die "WeeChat is not installed or is not available in PATH"
}

# Resolve the directory where WeeChat stores configuration and TLS certificates.
resolve_weechat_config_dir() {
    if [[ -n "$WEECHAT_HOME_OVERRIDE" ]]; then
        WEECHAT_CONFIG_DIR="$WEECHAT_HOME_OVERRIDE"
    elif [[ -n "${WEECHAT_HOME:-}" ]]; then
        WEECHAT_CONFIG_DIR="$WEECHAT_HOME"
    elif [[ -n "${XDG_CONFIG_HOME:-}" ]]; then
        WEECHAT_CONFIG_DIR="${XDG_CONFIG_HOME}/weechat"
    else
        WEECHAT_CONFIG_DIR="${HOME}/.config/weechat"
    fi

    CERT_PATH="${WEECHAT_CONFIG_DIR}/${CERT_FILE_RELATIVE}"
}

# Reject control characters and command separators before values reach WeeChat commands.
validate_freeform_value() {
    local label="$1"
    local value="$2"

    [[ "$value" != *$'\n'* && "$value" != *$'\r'* && "$value" != *';'* ]] \
        || die "$label contains an unsupported control character or ';'"
}

# Apply a conservative IRC nickname syntax to keep generated commands unambiguous.
validate_nick() {
    local value="$1"

    [[ "$value" =~ ^[A-Za-z_][A-Za-z0-9_-]*$ ]] \
        || die "nickname may contain only letters, digits, '_' and '-', and must not start with a digit or '-'"
}

# Apply a conservative ident syntax suitable for common IRC servers.
validate_username() {
    local value="$1"

    [[ "$value" =~ ^[A-Za-z0-9._-]+$ ]] \
        || die "username may contain only letters, digits, '.', '_' and '-'"
}

# Escape backslashes and double quotes for values embedded in quoted WeeChat commands.
weechat_escape() {
    local value="$1"

    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"

    printf '%s' "$value"
}

# Prompt for a value while providing a deterministic default for interactive use.
prompt_with_default() {
    local prompt="$1"
    local default_value="$2"
    local reply=""

    if [[ ! -t 0 ]]; then
        printf '%s' "$default_value"
        return
    fi

    read -r -p "${prompt} [${default_value}]: " reply
    printf '%s' "${reply:-$default_value}"
}

# Collect identity fields interactively when they were not supplied as CLI options.
collect_identity() {
    local login_default

    login_default="${USER:-$(id -un)}"

    if [[ -z "$NICK" ]]; then
        NICK="$(prompt_with_default "IRC nickname" "$login_default")"
    fi

    if [[ -z "$USERNAME" ]]; then
        USERNAME="$(prompt_with_default "IRC username/ident" "$NICK")"
    fi

    if [[ -z "$REALNAME" ]]; then
        REALNAME="$(prompt_with_default "IRC real name" "$NICK")"
    fi

    validate_nick "$NICK"
    validate_username "$USERNAME"
    validate_freeform_value "real name" "$REALNAME"
}

# Print the complete set of local changes before the user authorizes them.
print_plan() {
    cat <<EOF

Configuration plan
------------------
Server name:        $SERVER_NAME
Server address:     $SERVER_HOST
TLS port:           $SERVER_PORT
TLS verification:   enabled
Nickname:           $NICK
Username:           $USERNAME
Real name:          $REALNAME
WeeChat config dir: $WEECHAT_CONFIG_DIR
Client certificate: $CERT_PATH
Autoconnect:         enabled
SASL EXTERNAL:      not enabled during initial setup

No IRC connection will be made by this setup step.
No NickServ password will be requested.

EOF
}

# Ask for explicit consent before writing configuration or key material.
confirm_changes() {
    local reply=""

    if "$ASSUME_YES" || "$DRY_RUN"; then
        return
    fi

    [[ -t 0 ]] \
        || die "non-interactive setup requires --yes"

    read -r -p "Apply these changes? [y/N]: " reply

    case "$reply" in
        y|Y|yes|YES)
            ;;
        *)
            log "no changes were made"
            exit 0
            ;;
    esac
}

# Create a self-signed per-network client certificate used by Freenode CertFP.
#
# The private key and certificate intentionally share one PEM file because WeeChat's
# irc.server.<name>.tls_cert option expects a certificate file that can contain both.
# The key is unencrypted on disk so WeeChat can use it unattended; file permissions
# are therefore restricted to the current user with mode 0600.
generate_client_certificate() {
    local cert_dir temp_file

    cert_dir="${WEECHAT_CONFIG_DIR}/${CERT_DIR_RELATIVE}"

    if [[ -e "$CERT_PATH" && "$FORCE_CERT" != true ]]; then
        log "existing client certificate preserved: $CERT_PATH"
        return
    fi

    if "$DRY_RUN"; then
        if [[ -e "$CERT_PATH" ]]; then
            log "dry-run: would replace client certificate: $CERT_PATH"
        else
            log "dry-run: would generate client certificate: $CERT_PATH"
        fi
        return
    fi

    mkdir -p -- "$cert_dir"
    chmod 0700 -- "$cert_dir"

    temp_file="$(mktemp "${cert_dir}/.freenode.pem.tmp.XXXXXX")"

    # Remove partially generated private key material if OpenSSL is interrupted.
    trap 'rm -f -- "${temp_file:-}"' RETURN

    log "generating a 4096-bit RSA client certificate"

    openssl req \
        -x509 \
        -new \
        -newkey rsa:4096 \
        -sha256 \
        -days "$CERT_VALID_DAYS" \
        -nodes \
        -subj "/CN=${NICK}" \
        -out "$temp_file" \
        -keyout "$temp_file"

    chmod 0600 -- "$temp_file"
    mv -f -- "$temp_file" "$CERT_PATH"

    trap - RETURN

    log "client certificate written with mode 0600: $CERT_PATH"
}

# Execute WeeChat commands without connecting to any IRC server.
#
# Commands are passed as separate --run-command arguments instead of editing irc.conf
# directly. No secrets are included in these arguments.
run_weechat_commands() {
    local -a command=()
    local weechat_command

    if "$DRY_RUN"; then
        for weechat_command in "$@"; do
            printf 'weechat> %s\n' "$weechat_command"
        done
        return
    fi

    command=("$WEECHAT_BIN" "--no-connect")

    if [[ "$(basename "$WEECHAT_BIN")" == "weechat-headless" ]]; then
        command+=("--stdout")
    fi

    if [[ -n "$WEECHAT_HOME_OVERRIDE" ]]; then
        command+=("--dir" "$WEECHAT_HOME_OVERRIDE")
    fi

    for weechat_command in "$@"; do
        command+=("--run-command" "$weechat_command")
    done

    command+=(
        "--run-command" "/save"
        "--run-command" "/quit -yes"
    )

    "${command[@]}"
}

# Configure the Freenode server entry with TLS, identity, and the client certificate.
configure_weechat() {
    local nick_escaped username_escaped realname_escaped

    nick_escaped="$(weechat_escape "$NICK")"
    username_escaped="$(weechat_escape "$USERNAME")"
    realname_escaped="$(weechat_escape "$REALNAME")"

    log "configuring WeeChat without connecting to Freenode"

    run_weechat_commands \
        "/server add ${SERVER_NAME} ${SERVER_HOST}/${SERVER_PORT} -tls" \
        "/set irc.server.${SERVER_NAME}.addresses \"${SERVER_HOST}/${SERVER_PORT}\"" \
        "/set irc.server.${SERVER_NAME}.tls on" \
        "/set irc.server.${SERVER_NAME}.tls_verify on" \
        "/set irc.server.${SERVER_NAME}.tls_cert \"\${weechat_config_dir}/${CERT_FILE_RELATIVE}\"" \
        "/set irc.server.${SERVER_NAME}.autoconnect on" \
        "/set irc.server.${SERVER_NAME}.nicks \"${nick_escaped}\"" \
        "/set irc.server.${SERVER_NAME}.username \"${username_escaped}\"" \
        "/set irc.server.${SERVER_NAME}.realname \"${realname_escaped}\""
}

# Enable SASL EXTERNAL only after the certificate has been authorized in NickServ.
enable_sasl_external() {
    [[ -f "$CERT_PATH" ]] \
        || die "client certificate not found: $CERT_PATH"

    log "enabling SASL EXTERNAL for Freenode"

    run_weechat_commands \
        "/set irc.server.${SERVER_NAME}.sasl_mechanism external" \
        "/set irc.server.${SERVER_NAME}.sasl_fail disconnect"
}

# Print SHA-256 and legacy SHA-1 fingerprints for inspection without exposing the key.
show_fingerprints() {
    [[ -f "$CERT_PATH" ]] \
        || die "client certificate not found: $CERT_PATH"

    printf 'SHA-256: '
    openssl x509 -in "$CERT_PATH" -noout -fingerprint -sha256 \
        | sed 's/^sha256 Fingerprint=//I'

    printf 'SHA-1:   '
    openssl x509 -in "$CERT_PATH" -noout -fingerprint -sha1 \
        | sed 's/^sha1 Fingerprint=//I'
}

# Explain the one-time NickServ step that cannot safely be completed by this shell script.
print_next_steps() {
    cat <<EOF

Initial setup complete
----------------------
The WeeChat server entry and client certificate are ready.

Start WeeChat:
  weechat

Then connect:
  /connect $SERVER_NAME

If the nickname is not registered yet:
  /msg NickServ REGISTER <password> <email>

If the account already exists:
  /msg NickServ IDENTIFY <password>

Once identified, authorize the certificate currently presented by WeeChat:
  /msg NickServ CERT ADD

Then quit WeeChat and enable certificate-based SASL locally:
  ./$PROGRAM_NAME --enable-sasl-external

After that, reconnect. WeeChat will present the client certificate over TLS and
use SASL EXTERNAL without placing a NickServ password in this script.

Inspect the certificate at any time:
  ./$PROGRAM_NAME --show-fingerprint

Important:
  TLS encrypts WeeChat <-> Freenode transport.
  Traditional IRC private messages are not end-to-end encrypted by this setup.
EOF
}

# Parse command-line arguments while keeping interactive setup optional.
parse_args() {
    while (($# > 0)); do
        case "$1" in
            --nick)
                (($# >= 2)) || die "--nick requires a value"
                NICK="$2"
                shift 2
                ;;
            --username)
                (($# >= 2)) || die "--username requires a value"
                USERNAME="$2"
                shift 2
                ;;
            --realname)
                (($# >= 2)) || die "--realname requires a value"
                REALNAME="$2"
                shift 2
                ;;
            --weechat-home)
                (($# >= 2)) || die "--weechat-home requires a value"
                WEECHAT_HOME_OVERRIDE="$2"
                shift 2
                ;;
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            --yes)
                ASSUME_YES=true
                shift
                ;;
            --force-cert)
                FORCE_CERT=true
                shift
                ;;
            --enable-sasl-external)
                ENABLE_SASL_EXTERNAL=true
                shift
                ;;
            --show-fingerprint)
                SHOW_FINGERPRINT=true
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            -V|--version)
                printf '%s %s\n' "$PROGRAM_NAME" "$VERSION"
                exit 0
                ;;
            --)
                shift
                break
                ;;
            -*)
                die "unknown option: $1"
                ;;
            *)
                die "unexpected positional argument: $1"
                ;;
        esac
    done
}

# Main program flow.
main() {
    parse_args "$@"

    select_weechat_binary
    check_weechat_version
    require_command openssl
    require_command sed

    resolve_weechat_config_dir

    if "$SHOW_FINGERPRINT"; then
        show_fingerprints
        exit 0
    fi

    if "$ENABLE_SASL_EXTERNAL"; then
        enable_sasl_external
        log "SASL EXTERNAL enabled"
        exit 0
    fi

    collect_identity
    print_plan
    confirm_changes

    generate_client_certificate
    configure_weechat

    if "$DRY_RUN"; then
        log "dry-run complete; no changes were made"
        exit 0
    fi

    printf '\n'
    show_fingerprints
    print_next_steps
}

main "$@"
