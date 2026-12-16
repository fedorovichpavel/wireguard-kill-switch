import Darwin
import Foundation

enum PortableRoutes {
    private struct Failure: LocalizedError {
        let errorDescription: String?
        init(_ message: String) { errorDescription = message }
    }

    static func validate(_ text: String) throws {
        _ = try entries(in: text)
    }

    static func apply(_ text: String) throws -> String {
        let destinations = try entries(in: text)
        guard !destinations.isEmpty else {
            throw Failure("Добавьте адрес или выберите «Снять маршруты».")
        }
        var addresses = Set<String>()
        for destination in destinations {
            if let address = ipv4(destination) {
                addresses.insert(address)
            } else {
                addresses.formUnion(try resolve(destination))
            }
            guard addresses.count <= 128 else {
                throw Failure("Список содержит более 128 уникальных IPv4-адресов.")
            }
        }
        return try perform(["apply"] + addresses.sorted())
    }

    static func remove() throws -> String {
        try perform(["remove"])
    }

    private static func entries(in text: String) throws -> [String] {
        var result: [String] = []
        let lines = text.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: .newlines)
        for (index, line) in lines.enumerated() {
            let entry = line.trimmingCharacters(in: .whitespaces)
            if entry.isEmpty || entry.hasPrefix("#") { continue }
            let value = entry.lowercased()
            if let address = ipv4(value) {
                result.append(address)
            } else {
                let domain = value.hasSuffix(".") ? String(value.dropLast()) : value
                let labels = domain.split(separator: ".", omittingEmptySubsequences: false)
                guard domain.utf8.count <= 253,
                      labels.count >= 2,
                      labels.last?.utf8.contains(where: { (97...122).contains($0) }) == true,
                      labels.allSatisfy(validLabel) else {
                    throw Failure("Строка \(index + 1). Укажите точное доменное имя или IPv4-адрес.")
                }
                result.append(domain)
            }
            guard result.count <= 128 else {
                throw Failure("Можно указать до 128 строк с доменами и адресами.")
            }
        }
        return result
    }

    private static func validLabel(_ label: Substring) -> Bool {
        let bytes = label.utf8
        return (1...63).contains(bytes.count) && bytes.first != 45 && bytes.last != 45
            && bytes.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
    }

    private static func ipv4(_ value: String) -> String? {
        var addr = in_addr()
        guard inet_pton(AF_INET, value, &addr) == 1 else { return nil }
        let first = UInt32(bigEndian: addr.s_addr) >> 24
        guard first > 0, first != 127, first < 224 else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &addr, &buffer, socklen_t(buffer.count)) != nil else { return nil }
        let canonical = String(cString: buffer)
        return canonical == value ? canonical : nil
    }

    private static func resolve(_ domain: String) throws -> Set<String> {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(domain + ".", nil, &hints, &result) == 0, let result else {
            throw Failure("Системный DNS не нашёл IPv4-адрес для \(domain). Маршруты не изменены.")
        }
        defer { freeaddrinfo(result) }
        var addresses = Set<String>()
        var cursor: UnsafeMutablePointer<addrinfo>? = result
        while let node = cursor {
            let address = node.pointee
            var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(address.ai_addr, address.ai_addrlen, &hostname, socklen_t(hostname.count),
                           nil, 0, NI_NUMERICHOST) == 0,
               let ip = ipv4(String(cString: hostname)) {
                addresses.insert(ip)
            }
            cursor = address.ai_next
        }
        guard !addresses.isEmpty else {
            throw Failure("Для \(domain) нет поддерживаемых IPv4-адресов. Маршруты не изменены.")
        }
        return addresses
    }

    private static func perform(_ arguments: [String]) throws -> String {
        let program = """
            on run args
                set cmd to "/bin/sh -c " & quoted form of (item 1 of args) & " wireguard-control"
                repeat with value in items 2 thru -1 of args
                    set cmd to cmd & " " & quoted form of (contents of value)
                end repeat
                return do shell script (cmd & " 2>&1") with administrator privileges
            end run
            """
        let task = Process()
        let output = Pipe()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        task.arguments = ["-e", program, routeScript] + arguments
        task.standardInput = FileHandle.nullDevice
        task.standardOutput = output
        task.standardError = output
        try task.run()
        try output.fileHandleForWriting.close()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()
        let message = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard task.terminationStatus == 0 else {
            throw Failure(message.isEmpty ? "Не удалось изменить маршруты." : message)
        }
        return message
    }

    private static let routeScript = #"""
        set -eu
        PATH=/usr/bin:/bin:/usr/sbin:/sbin
        export PATH LC_ALL=C
        umask 077

        fail() { printf '%s\n' "$*" >&2; exit 1; }

        action=$1
        shift
        case "$action" in apply|remove) ;; *) fail 'Неизвестная операция.' ;; esac

        state_dir=/var/db/local.wireguard-kill-switch
        if [ ! -e "$state_dir" ]; then
            /bin/mkdir -m 700 "$state_dir" || fail 'Не удалось создать каталог состояния маршрутов.'
        fi
        [ ! -L "$state_dir" ] && [ -d "$state_dir" ] &&
            [ "$(/usr/bin/stat -f '%u %Lp' "$state_dir")" = '0 700' ] ||
            fail 'Каталог состояния маршрутов должен принадлежать root и иметь права 700.'
        lock="$state_dir/routes.lock"
        /usr/bin/shlock -f "$lock" -p $$ ||
            fail 'Обновление маршрутов уже выполняется.'
        tmp="$state_dir/routes.tmp"
        trap '/bin/rm -f "$lock" "$tmp"' EXIT

        boot=$(/usr/sbin/sysctl -n kern.bootsessionuuid) ||
            fail 'Не удалось определить идентификатор сеанса загрузки.'
        manifest="$state_dir/routes"
        last_boot="$state_dir/boot"
        if [ ! -f "$last_boot" ] || [ "$(/bin/cat "$last_boot")" != "$boot" ]; then
            : > "$manifest"
            printf '%s\n' "$boot" > "$last_boot"
        fi

        triplet() {
            /usr/bin/awk '
                $1 == "destination:" { dest=$2 }
                $1 == "gateway:" { gw=$2 }
                $1 == "interface:" { iface=$2 }
                $1 == "flags:" {
                    gsub(/[<>]/, "", $2)
                    flags="," $2 ","
                }
                END {
                    if (index(flags, ",HOST,")) {
                        print dest, gw, iface, (index(flags, ",PROTO2,") ? "marked" : "unmarked")
                    }
                }
            '
        }

        forget() {
            /usr/bin/awk -v ip="$1" '$1 != ip' "$manifest" > "$tmp"
            /bin/mv -f "$tmp" "$manifest"
        }

        errors=0
        if [ "$action" = apply ]; then
            gateway_pair=$(/usr/sbin/netstat -nr -f inet | /usr/bin/awk '
                $1 == "default" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ &&
                $4 ~ /^en[0-9]+$/ && $3 ~ /U/ && $3 ~ /G/ { print $2, $4; exit }
            ')
            [ -n "$gateway_pair" ] || fail 'IPv4-шлюз Wi-Fi или Ethernet не найден.'
            gateway=${gateway_pair% *}
            interface=${gateway_pair#* }
            for ip do
                if ! route_info=$(/sbin/route -n get -inet "$ip" 2>/dev/null); then
                    printf '%s\n' "$ip: системный маршрут недоступен. Адрес пропущен."
                    errors=1
                    continue
                fi
                existing=$(printf '%s\n' "$route_info" | triplet)
                recorded=$(/usr/bin/awk -v ip="$ip" '$1 == ip { print }' "$manifest")
                if [ "$existing" = "$ip $gateway $interface marked" ] &&
                   [ "$recorded" = "$ip $gateway $interface" ]; then
                    printf '%s\n' "$ip: уже применён."
                    continue
                fi
                case "$existing" in
                    "$ip "*)
                        printf '%s\n' "$ip: уже есть отдельный маршрут. Адрес пропущен."
                        errors=1
                        continue
                        ;;
                esac
                [ -z "$recorded" ] || forget "$ip"
                printf '%s\n' "$ip $gateway $interface" >> "$manifest"
                if /sbin/route -n add -inet -host -proto2 "$ip" "$gateway" -ifp "$interface"; then
                    if ! route_info=$(/sbin/route -n get -inet "$ip" 2>/dev/null) ||
                       [ "$(printf '%s\n' "$route_info" | triplet)" != "$ip $gateway $interface marked" ]; then
                        printf '%s\n' "$ip: не удалось подтвердить параметры добавленного маршрута."
                        errors=1
                    fi
                else
                    forget "$ip"
                    errors=1
                fi
            done
            [ "$errors" -eq 0 ] ||
                fail 'Некоторые маршруты не применены. Ранее настроенные маршруты сохранены.'
        fi

        removed=0
        while read -r ip old_gateway old_interface; do
            [ -n "$ip" ] || continue
            if [ "$action" = apply ]; then
                keep=0
                for requested do
                    if [ "$requested" = "$ip" ]; then keep=1; break; fi
                done
                [ "$keep" -eq 0 ] || continue
            fi
            if ! route_info=$(/sbin/route -n get -inet "$ip" 2>/dev/null); then
                printf '%s\n' "$ip: не удалось проверить наличие маршрута. Запись сохранена."
                errors=1
                continue
            fi
            existing=$(printf '%s\n' "$route_info" | triplet)
            case "$existing" in
                "$ip $old_gateway $old_interface marked")
                    if /sbin/route -n delete -inet -host "$ip" "$old_gateway" -ifp "$old_interface"; then
                        forget "$ip"
                        removed=$((removed + 1))
                    else
                        errors=1
                    fi
                    ;;
                "$ip "*)
                    printf '%s\n' "$ip: параметры изменились. Маршрут не затронут."
                    errors=1
                    ;;
                *) forget "$ip" ;;
            esac
        done < "$manifest"
        [ "$errors" -eq 0 ] || fail 'Некоторые маршруты не удалось безопасно снять.'
        printf 'Маршруты в журнале: %s. Снято за эту операцию: %s.\n' "$(/usr/bin/awk 'END { print NR }' "$manifest")" "$removed"
        """#
}
