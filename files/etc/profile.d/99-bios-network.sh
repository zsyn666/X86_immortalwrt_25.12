if [ -t 0 ] && [ -t 1 ] && [ -z "${SSH_CONNECTION:-}${SSH_TTY:-}" ] &&
   [ ! -f /etc/config/.bios-network-configured ]; then
    case "$(readlink /proc/self/fd/0)" in
        /dev/console|/dev/tty[0-9]*|/dev/ttyS[0-9]*|/dev/hvc[0-9]*)
            attempt=0
            while [ ! -f /etc/config/.bios-first-boot-ready ] && [ "$attempt" -lt 90 ]; do
                attempt=$((attempt + 1))
                sleep 1
            done
            if [ -f /etc/config/.bios-first-boot-ready ] &&
               ubus -t 60 wait_for network >/dev/null 2>&1; then
                /usr/sbin/network-setup
            else
                printf '%s\n' '首次启动设置未就绪。请检查系统日志。' >&2
            fi
            unset attempt
            ;;
    esac
fi
