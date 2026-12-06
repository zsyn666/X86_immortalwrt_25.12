if [ -t 0 ] && [ -t 1 ] && [ -x /usr/sbin/console-zh ]; then
    case "$(readlink /proc/self/fd/0)" in
        /dev/tty[0-9]*|/dev/console) /usr/sbin/console-zh || : ;;
    esac
fi
