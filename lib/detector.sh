#!/bin/bash
#==============================================================
# SwiftBan - 检测引擎
# 11 个维度: 444扫描 / 404扫描 / 恶意路径 / 漏洞载荷 / 可疑UA
#           登录爆破 / 单接口高频 / 单接口速率 / 空UA / 高频观察
#==============================================================

#---------------- 状态管理 ----------------
_state_file() { echo "${STATE_DIR}/banlist.txt"; }
_banlog_file() { echo "${STATE_DIR}/ban.log"; }

# 封禁（规则写入成功才记录状态，避免 banlist 与防火墙不一致）
det_ban() {
    local ip="$1" reason="$2" tmp state
    ip=$(wl_normalize_ip "$ip") || { log_error "无效的封禁 IP: $1"; return 1; }
    if declare -F rt_may_enforce >/dev/null && ! rt_may_enforce; then
        log_error "正式检测已停止，拒绝新增封禁"
        return 1
    fi
    # 白名单静默跳过
    if wl_is_whitelisted "$ip"; then
        return 0
    fi
    if fw_is_banned "$ip"; then
        return 0
    fi
    if ! fw_ban "$ip"; then
        return 1
    fi
    state=$(_state_file)
    tmp=$(mktemp "$STATE_DIR/.banlist-${RT_RUN_ID:-standalone}.XXXXXX") || { fw_unban "$ip"; return 1; }
    if { [[ ! -f "$state" ]] || cat "$state"; } > "$tmp" &&
        printf '%s|%s|%s|%s\n' "$ip" "$NOW" "$BAN_TTL" "$reason" >> "$tmp" &&
        mv "$tmp" "$state"; then :
    else
        rm -f "$tmp"
        fw_unban "$ip" || true
        log_error "封禁状态写入失败: $ip"
        return 1
    fi
    if declare -F rt_metrics_inc >/dev/null; then rt_metrics_inc new_bans; fi
    log_action "BAN $ip | ttl=${BAN_TTL}s | $reason"
}

# 恢复历史封禁（规则丢失后）
det_restore() {
    local ip ts ttl reason failed=0
    while IFS='|' read -r ip ts ttl reason; do
        [[ -z "$ip" ]] && continue
        if declare -F rt_may_enforce >/dev/null && ! rt_may_enforce; then return 1; fi
        if [[ "$ttl" != "0" ]] && (( NOW - ts >= ttl )); then
            continue
        fi
        wl_is_whitelisted "$ip" && continue
        if [[ "$ip" == *:* ]] && ! fw_ipv6_chain_available; then
            log_warn "IPv6 工具或防火墙链不可用，保留 IPv6 记录并跳过恢复: $ip"
            continue
        fi
        if ! fw_is_banned "$ip"; then
            if ! fw_ban "$ip"; then
                failed=1
                continue
            fi
            log_action "RESTORE $ip | $reason"
        fi
    done < "$(_state_file)"
    (( failed == 0 ))
}

# 过期解封
det_unban_expired() {
    local tmp snapshot state ip ts ttl reason failed=0 keep
    state=$(_state_file)
    tmp=$(mktemp "$STATE_DIR/.expired-${RT_RUN_ID:-standalone}.XXXXXX") || return 1
    snapshot=$(mktemp "$STATE_DIR/.expired-${RT_RUN_ID:-standalone}.XXXXXX") || { rm -f "$tmp"; return 1; }
    if ! cat "$state" > "$snapshot"; then
        rm -f "$tmp" "$snapshot"
        log_error "读取封禁状态失败，保留原文件"
        return 1
    fi
    # shellcheck disable=SC2094 # 失败时删除快照，绝不改写正在读取的快照。
    while IFS='|' read -r ip ts ttl reason || [[ -n "$ip" ]]; do
        [[ -z "$ip" ]] && continue
        keep=1
        if [[ "$ttl" != "0" ]] && (( NOW - ts >= ttl )); then
            if [[ "$ip" == *:* ]] && ! command -v ip6tables >/dev/null 2>&1; then
                log_warn "缺少 ip6tables，保留过期 IPv6 记录等待核验: $ip" || true
            elif fw_unban "$ip"; then
                keep=0
                log_action "UNBAN(expired) $ip | $reason"
            else failed=1; fi
        fi
        if (( keep )) && ! printf '%s|%s|%s|%s\n' "$ip" "$ts" "$ttl" "$reason" >> "$tmp"; then
            rm -f "$tmp" "$snapshot"
            log_error "写入封禁状态失败，保留原文件"
            return 1
        fi
    done < "$snapshot"
    rm -f "$snapshot"
    if ! mv "$tmp" "$state"; then rm -f "$tmp"; return 1; fi
    (( failed == 0 ))
}

det_phase() {
    if declare -F rt_phase >/dev/null; then rt_phase "$1"; fi
}

#---------------- 日志解析与收集 ----------------
# macOS 系统 awk 缺少 mktime；优先选择 gawk，否则保留 mawk 支持。
det_awk() {
    if command -v gawk >/dev/null 2>&1; then gawk "$@"; else awk "$@"; fi
}

det_check_config() {
    local name value
    case "$LOG_FORMAT" in
        auto|npm_standard|npm_proxy|combined|apache_common|apache_combined|apache_vhost_combined) ;;
        *) log_error "不支持的 LOG_FORMAT: $LOG_FORMAT"; return 1 ;;
    esac
    for name in WINDOW BAN_TTL LIMIT_444 LIMIT_SCAN LIMIT_EVILPATH LIMIT_PAYLOAD LIMIT_UA LIMIT_AUTH LIMIT_API LIMIT_API_RATE LIMIT_EMPTYUA LIMIT_HIGHFREQ WATCH_RETENTION_DAYS; do
        if [[ "$name" == WATCH_RETENTION_DAYS ]]; then value="${WATCH_RETENTION_DAYS:-7}"
        else value="${!name}"; fi
        if [[ "$name" == BAN_TTL && "$value" == 0 ]]; then continue; fi
        if [[ ! "$value" =~ ^[1-9][0-9]*$ ]] || (( ${#value} > 10 )); then
            log_error "$name 必须为 1–2147483647 的整数（BAN_TTL 允许 0 表示永久）"
            return 1
        fi
        if (( value > 2147483647 )); then log_error "$name 超出支持范围"; return 1; fi
    done
    for name in SAFE_PATH GIT_SAFE EVIL_PATH EVIL_EXCLUDE EVIL_PAYLOAD EVIL_UA LOGIN_PATH; do
        value="${!name}"
        # EVIL_EXCLUDE 允许为空（不排除任何路径），其余正则必须非空。
        if [[ "$name" == EVIL_EXCLUDE && -z "$value" ]]; then continue; fi
        if [[ -z "$value" ]] || ! SWIFTBAN_REGEX="$value" det_awk '
            BEGIN {matched=("" ~ ENVIRON["SWIFTBAN_REGEX"]);exit 0}
        ' >/dev/null 2>&1; then
            log_error "$name 必须为非空且有效的正则表达式"
            return 1
        fi
    done
}

# 输入协议：来源文件<TAB>日志家族<TAB>原始行；history 查询不限制修改时间。
det_collect() {
    local wd="$1" scope="${2:-recent}" file base family suffix identity after seen="|"
    if [[ "$scope" == history ]]; then
        find "$LOG_DIR" -maxdepth 1 -type f -name '*access.log*' -print0 > "$wd/files" || return 1
    else
        find "$LOG_DIR" -maxdepth 1 -type f -name '*access.log*' -mmin -3 -print0 > "$wd/files" || return 1
    fi
    : > "$wd/input.tsv" || return 1
    while IFS= read -r -d '' file; do
        base="${file##*/}"
        if [[ "$base" == *access.log ]]; then
            family="$file"
        elif [[ "$base" == *access.log.* || "$base" == *access.log-* ]]; then
            family="${file%access.log*}access.log"
            suffix="${file#"$family"}"
            [[ "$suffix" =~ ^\.[0-9]+$ || "$suffix" =~ ^[-.][0-9]{4}-?[0-9]{2}-?[0-9]{2}([-.][0-9]+)?$ ]] || continue
        else
            continue
        fi
        if [[ "$file" =~ [[:cntrl:]] ]]; then
            log_error "日志路径含不支持的控制字符"
            return 1
        fi
        identity=$(stat -c '%d:%i' "$file" 2>/dev/null) ||
            identity=$(stat -f '%d:%i' "$file") || return 1
        [[ "$seen" == *"|$identity|"* ]] && continue
        seen="$seen$identity|"
        # shellcheck disable=SC2094 # 读取日志文件，追加的是独立临时目录中的协议文件。
        if ! SWIFTBAN_SOURCE="$file" SWIFTBAN_FAMILY="$family" det_awk '
            { print ENVIRON["SWIFTBAN_SOURCE"] "\t" ENVIRON["SWIFTBAN_FAMILY"] "\t" $0 }
        ' < "$file" >> "$wd/input.tsv"; then
            return 1
        fi
        after=$(stat -c '%d:%i' "$file" 2>/dev/null) ||
            after=$(stat -f '%d:%i' "$file") || return 1
        [[ "$identity" == "$after" ]] || return 1
    done < "$wd/files"
}

# 输出 TSV：epoch、IP、最终状态、方法、Host、完整 URI、UA、Referer、来源。
# 可选第4参数为查询IP：输出 epoch、来源、原始行号、原始行，不做轮转去重。
# 保留转义文本，不解码 URL 或 \xXX，防止记录/字段分隔符注入。
det_parse() {
    local future_path=""
    if (( $# >= 5 )); then future_path="$5"; fi
    local src="$1" dst="$2" stats="$3" query_ip="${4:-}"
    LC_ALL=C TZ=UTC SWIFTBAN_STATS="$stats" SWIFTBAN_QUERY_IP="$query_ip" SWIFTBAN_FUTURE="$future_path" det_awk \
        -v now="$NOW_EPOCH" -v win="$WINDOW" -v fmt="$LOG_FORMAT" "$(ip_awk)"'
    function validip(s) {return ip_canon(s)!=""}
    # 引号内的 [Client ...] 只是字符串，不是结构化字段。
    function tokens(s, i,c,start,q,v,n) {
        for(i in t) delete t[i]
        for(i in kind) delete kind[i]
        i=1; n=0
        while(i<=length(s)) {
            if(substr(s,i,1)==" ") {i++; continue}
            c=substr(s,i,1); v=""
            if(c=="\"" || c=="[") {
                q=(c=="\"" ? "\"" : "]")
                kind[++n]=(c=="\"" ? "q" : "b"); i++
                while(i<=length(s) && substr(s,i,1)!=q) {
                    c=substr(s,i,1)
                    if(c=="\\" && q=="\"") {
                        if(i==length(s)) return 0
                        v=v c substr(s,i+1,1); i+=2
                    } else {v=v c; i++}
                }
                if(i>length(s)) return 0
                i++
                if(i<=length(s) && substr(s,i,1)!=" ") return 0
            } else {
                kind[++n]="w"; start=i
                while(i<=length(s) && substr(s,i,1)!=" ") i++
                v=substr(s,start,i-start)
                if(v~/["\[\]]/) return 0
            }
            t[n]=v
        }
        return n
    }
    # ISO 8601：yyyy-MM-ddTHH:mm:ss 且必须带时区（Z、±HHMM 或 ±HH:MM）。
    # 不支持空格分隔或无时区写法，避免本地时间歧义。
    function iso_timestamp(s, a,date,zone,wall,h,m,z) {
        if(s!~/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}:?[0-9]{2})$/) return -1
        split(s,a,"T"); date=a[1]
        zone=substr(s,20)
        split(date,a,/-/)
        if(a[1]+0<1970 || a[2]+0<1 || a[2]+0>12) return -1
        wall=mktime(a[1] " " a[2] " " a[3] " " substr(s,12,2) " " substr(s,15,2) " " substr(s,18,2) " 0")
        if(wall<0 || strftime("%Y-%m-%dT%H:%M:%S",wall)!=substr(s,1,19)) return -1
        if(zone=="Z") return wall
        z=zone; gsub(/:/,"",z)
        h=substr(z,2,2)+0; m=substr(z,4,2)+0
        if(h>23 || m>59) return -1
        return wall-(substr(zone,1,1)=="+" ? 1 : -1)*(h*3600+m*60)
    }
    function timestamp(s, a,n,date,zone,wall,h,m) {
        if(s ~ /^[0-9]{4}-/) return iso_timestamp(s)
        n=split(s,a," ")
        if(n!=2) return -1
        date=a[1]; zone=a[2]
        if(date!~/^[0-9]{2}\/[A-Z][a-z]{2}\/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2}$/ ||
           zone!~/^[+-][0-9]{4}$/) return -1
        split(date,a,/[\/:]/)
        if(!(a[2] in months) || a[3]+0<1970) return -1
        wall=mktime(a[3] " " months[a[2]] " " a[1] " " a[4] " " a[5] " " a[6] " 0")
        if(wall<0 || strftime("%d/%b/%Y:%H:%M:%S",wall)!=date) return -1
        h=substr(zone,2,2)+0; m=substr(zone,4,2)+0
        if(h>23 || m>59) return -1
        return wall-(substr(zone,1,1)=="+" ? 1 : -1)*(h*3600+m*60)
    }
    function method(s) {return s=="-" || s~/^[A-Z]+$/}
    function parse(s, family, n,i,j,k,up,a,num,detected,vhost,request_parts) {
        n=tokens(s)
        if(!n) return 0
        if(kind[1]=="b") {
            j=0
            for(i=3;i+9<=n;i++) {
                if(t[i]=="-" && kind[i]=="w" && method(t[i+1]) &&
                   kind[i+1]=="w" && t[i+2]~/^https?$/ && kind[i+2]=="w" &&
                   (kind[i+3]=="w" || (kind[i+3]=="b" && index(t[i+3],":") && validip(t[i+3]))) &&
                   kind[i+4]=="q" && kind[i+5]=="b" &&
                   t[i+5]~/^Client /) {
                    if(j) return 0
                    j=i
                }
            }
            if(!j || t[j-1]!~/^[1-5][0-9]{2}$/ || kind[j-1]!="w") return 0
            detected=(j==3 ? "npm_standard" : "npm_proxy")
            if(detected=="npm_proxy") {
                if(j<5 || t[2]!~/^(-|MISS|BYPASS|EXPIRED|STALE|UPDATING|REVALIDATED|HIT)$/) return 0
                up=t[3]
                for(k=4;k<=j-2;k++) up=up " " t[k]
                if(up!~/^(-|[0-9]{3})( *[,:] *(-|[0-9]{3}))*$/) return 0
                for(k=2;k<=j-2;k++) if(kind[k]!="w") return 0
            }
            if(kind[j+6]!="b" || t[j+6]!~/^Length [0-9]+$/ ||
               kind[j+7]!="b" || t[j+7]!~/^Gzip /) return 0
            k=j+8
            if(kind[k]=="b" && t[k]~/^Sent-to /) k++
            if(k+1>n || kind[k]!="q" || kind[k+1]!="q") return 0
            ip=substr(t[j+5],8); status=t[j-1]; verb=t[j+1]
            host=tolower(t[j+3]); uri=t[j+4]; ua=t[k]; ref=t[k+1]; stamp=t[1]
            if(kind[j+3]=="b") host="[" host "]"
            if(host=="" || host~/[[:space:]]/) return 0
        } else if(n==7 && kind[1]=="w" && kind[2]=="w" && kind[3]=="w" &&
                  kind[4]=="b" && kind[5]=="q" && kind[6]=="w" && kind[7]=="w" &&
                  t[6]~/^[1-5][0-9]{2}$/ && t[7]~/^(-|[0-9]+)$/) {
            detected="apache_common"
            ip=t[1]; stamp=t[4]; status=t[6]; host="@file:" family
            ua="__SWIFTBAN_NOT_LOGGED__"; ref="__SWIFTBAN_NOT_LOGGED__"
            if(t[5]=="-") {verb="-"; uri="-"}
            else {
                num=split(t[5],request_parts," ")
                if(num!=3 || !method(request_parts[1]) || request_parts[3]!~/^HTTP\/[0-9]+(\.[0-9]+)?$/) return 0
                verb=request_parts[1]; uri=request_parts[2]
            }
        } else if(n>=10 && kind[1]=="w" && kind[2]=="w" &&
                  kind[3]=="w" && kind[4]=="w" && kind[5]=="b" &&
                  kind[6]=="q" && kind[7]=="w" && kind[8]=="w" &&
                  kind[9]=="q" && kind[10]=="q" && validip(t[2]) &&
                  t[7]~/^[1-5][0-9]{2}$/ && t[8]~/^(-|[0-9]+)$/) {
            detected="apache_vhost_combined"
            ip=t[2]; stamp=t[5]; status=t[7]; host=tolower(t[1])
            sub(/:[0-9]+$/, "", host)
            if(host=="" || host=="-") host="@file:" family
            if(t[6]=="-") {verb="-"; uri="-"}
            else {
                num=split(t[6],request_parts," ")
                if(num!=3 || !method(request_parts[1]) || request_parts[3]!~/^HTTP\/[0-9]+(\.[0-9]+)?$/) return 0
                verb=request_parts[1]; uri=request_parts[2]
            }
            ref=t[9]; ua=t[10]
        } else {
            detected="combined"
            if(n<9 || kind[1]!="w" || kind[2]!="w" || kind[3]!="w" ||
               kind[4]!="b" || kind[5]!="q" || kind[6]!="w" ||
               t[6]!~/^[1-5][0-9]{2}$/ || t[7]!~/^(-|[0-9]+)$/ ||
               kind[7]!="w" || kind[8]!="q" || kind[9]!="q") return 0
            ip=t[1]; stamp=t[4]; status=t[6]; host="@file:" family
            ua=t[9]; ref=t[8]
            if(t[5]=="-") {verb="-"; uri="-"}
            else {
                num=split(t[5],a," ")
                if(num!=3 || !method(a[1]) || a[3]!~/^HTTP\/[0-9]+(\.[0-9]+)?$/) return 0
                verb=a[1]; uri=a[2]
            }
        }
        if(fmt!="auto" && fmt!=detected && !(fmt=="apache_combined" && detected=="combined")) return 0
        ip=ip_canon(ip)
        if(ip=="" || uri=="" || uri~/[[:space:]]/) return 0
        epoch=timestamp(stamp)
        if(epoch<0) return 0
        return 1
    }
    BEGIN {
        OFS="\t"
        split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", names, " ")
        for(i=1;i<=12;i++) months[names[i]]=i
    }
    {
        first=index($0,"\t")
        source=substr($0,1,first-1); rest=substr($0,first+1)
        second=index(rest,"\t"); family=substr(rest,1,second-1); rest=substr(rest,second+1)
        event_id=""; group_id=""
        third=index(rest,"\t")
        if(third) {
            possible_id=substr(rest,1,third-1)
            remainder=substr(rest,third+1)
            fourth=index(remainder,"\t")
            if(possible_id~/^[0-9]+:[0-9]+:[0-9]+:[0-9]+$/ && fourth) {
                event_id=possible_id
                group_id=substr(remainder,1,fourth-1)
                raw=substr(remainder,fourth+1)
            } else raw=rest
        } else raw=rest
        sources[source]=1
        source_line=++source_lines[source]
        if(!first || !second || raw~/[[:cntrl:]]/ || !parse(raw,family)) {
            invalid[source]++; next
        }
        if(epoch>now) {
            future[source]++
            if(event_id!="" && ENVIRON["SWIFTBAN_FUTURE"]!="")
                print event_id >> ENVIRON["SWIFTBAN_FUTURE"]
            next
        }
        if(epoch<now-win) {expired[source]++; next}
        valid[source]++
        # 复核模式保留每条原始记录和行号，不使用轮转去重后的统计输出。
        if(ENVIRON["SWIFTBAN_QUERY_IP"]!="") {
            if(ip==ENVIRON["SWIFTBAN_QUERY_IP"]) print epoch,source,source_line,raw
            next
        }
        if(event_id!="") {
            # Stateful collection resolves overlap across the complete event window.
            print epoch,ip,status,verb,host,uri,ua,ref,source,event_id,group_id,family,raw
        } else {
            # 同家族跨文件采用最大重数，避免轮转重叠引起重复封禁统计。
            occurrence=++perfile[source SUBSEP raw]
            key=family SUBSEP raw
            if(occurrence<=maximum[key]) {duplicate[source]++; next}
            maximum[key]=occurrence
            print epoch,ip,status,verb,host,uri,ua,ref,source
        }
    }
    END {
        for(source in sources)
            print source,valid[source]+0,invalid[source]+0,expired[source]+0,future[source]+0,duplicate[source]+0 > ENVIRON["SWIFTBAN_STATS"]
    }' "$src" > "$dst"
}

#---------------- 主检测流程 ----------------
det_run() (
    local dry_run="${1:-0}" workdir cnt lines source valid invalid expired future duplicate dry_tmp="" candidates=""
    det_check_config || return 1
    if ! det_awk 'BEGIN {if(mktime("2026 11 12 00 00 00")<0 || "123" !~ /^[0-9]{3}$/) exit 1}' >/dev/null 2>&1; then
        log_error "当前 awk 需要支持 mktime 和区间正则，请安装 gawk 或较新版本 mawk"
        return 1
    fi
    if [[ -n "${RT_RUN_DIR:-}" ]]; then
        workdir="$RT_RUN_DIR/work"
        mkdir -p "$workdir" || return 1
    else workdir=$(mktemp -d) || return 1; fi
    trap 'rm -rf "$workdir"; if [[ -n "$dry_tmp" ]]; then rm -f "$dry_tmp"; fi' EXIT
    NOW=$(date -u +%s)
    NOW_EPOCH="$NOW"
    if [[ "$dry_run" != "1" ]]; then
        if declare -F rt_may_enforce >/dev/null; then rt_may_enforce || return 1; fi
        det_phase maintenance || return 1
        mkdir -p "$STATE_DIR" || return 1
        touch "$(_state_file)" "$(_banlog_file)" || return 1
        det_restore || return 1
        det_unban_expired || return 1
    fi
    mkdir -p "$STATE_DIR/scan" || return 1
    det_phase collecting || return 1
    if ! det_scan_collect "$workdir"; then
        log_error "日志收集失败，本轮停止新增封禁"
        return 1
    fi
    if declare -F rt_metrics_fact >/dev/null; then
        rt_metrics_fact files "$(wc -l < "$workdir/files" | tr -d ' ')"
        rt_metrics_fact lines_read "$(wc -l < "$workdir/input.tsv" | tr -d ' ')"
        if [[ -n "${RT_RUN_DIR:-}" && -r "$RT_RUN_DIR/files.tsv" ]]; then
            rt_metrics_fact bytes_read "$(awk -F '\t' '{n+=$4} END {print n+0}' "$RT_RUN_DIR/files.tsv")"
        else rt_metrics_fact bytes_read 0; fi
    fi
    : > "$workdir/stats.tsv" || return 1
    : > "$workdir/future.tsv" || return 1
    det_phase parsing || return 1
    if ! det_parse "$workdir/input.tsv" "$workdir/recent.new.tsv" "$workdir/stats.tsv" "" "$workdir/future.tsv"; then
        log_error "日志解析程序失败，本轮停止新增封禁"
        return 1
    fi
    if ! det_scan_rewind_future "$workdir"; then
        log_error "未来日志时间处理失败，本轮不推进日志游标"
        return 1
    fi
    if ! det_scan_prepare "$workdir"; then
        log_error "扫描事件状态合并失败，本轮停止新增封禁"
        return 1
    fi
    if declare -F rt_metrics_fact >/dev/null; then
        awk -F '\t' '{v+=$2;i+=$3;e+=$4;f+=$5;d+=$6} END {
            printf "valid\t%d\ninvalid\t%d\nexpired\t%d\nfuture\t%d\nduplicate\t%d\n",v,i,e,f,d
        }' "$workdir/stats.tsv" | while IFS=$'\t' read -r key value; do rt_metrics_fact "$key" "$value"; done
        rt_metrics_fact window_events "$(wc -l < "$workdir/recent.log" | tr -d ' ')"
    fi
    while IFS=$'\t' read -r source valid invalid expired future duplicate; do
        log_info "日志解析 $source | 有效=$valid 格式错误=$invalid 过期=$expired 未来=$future 重复=$duplicate"
        if (( invalid > 0 )); then
            log_warn "日志 $source 存在无法解析的记录，已跳过"
        fi
    done < "$workdir/stats.tsv"
    det_phase extracting || return 1
    if ! det_detect_all "$workdir"; then
        log_error "日志统计失败，本轮停止新增封禁"
        return 1
    fi
    local WATCH_PENDING="$workdir/watch.tsv"
    local WATCH_EVENTS="$workdir/recent.events.tsv"
    : > "$WATCH_PENDING" || return 1
    det_phase deciding || return 1
    if [[ "$dry_run" == "1" ]]; then
        mkdir -p "$STATE_DIR" || return 1
        candidates="$workdir/candidates.tsv"
        : > "$candidates" || return 1
        det_decide "$workdir" dry "$candidates" || return 1
        if declare -F rt_metrics_fact >/dev/null; then
            rt_metrics_fact candidates "$(wc -l < "$candidates" | tr -d ' ')"
        fi
        dry_tmp=$(mktemp "$STATE_DIR/.dry-run-${RT_RUN_ID:-standalone}.XXXXXX") || return 1
        {
            printf '# mode\tdry-run\n# run_id\t%s\n' "${RT_RUN_ID:-standalone}"
            printf '# started_utc\t%s\n# finished_utc\t%s\n' \
                "$(date -u -d "@$NOW_EPOCH" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date -u -r "$NOW_EPOCH" '+%Y-%m-%dT%H:%M:%SZ')" \
                "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
            printf '# log_format\t%s\n# log_directory\t%s\n# file_mtime_filter\tlast_3_minutes\n# entry_window_seconds\t%s\n' \
                "$LOG_FORMAT" "$LOG_DIR" "$WINDOW"
            printf '# thresholds\t444=%s,scan=%s,evilpath=%s,payload=%s,ua=%s,auth=%s,api=%s,api_rate=%s,emptyua=%s\n' \
                "$LIMIT_444" "$LIMIT_SCAN" "$LIMIT_EVILPATH" "$LIMIT_PAYLOAD" "$LIMIT_UA" "$LIMIT_AUTH" "$LIMIT_API" "$LIMIT_API_RATE" "$LIMIT_EMPTYUA"
            printf '# source_files\n'
            while IFS= read -r source || [[ -n "$source" ]]; do
                [[ -n "$source" ]] && printf '# file\t%s\n' "$source"
            done < "$workdir/files"
            printf '# parse_stats: path\tvalid\tinvalid\texpired\tfuture\tduplicate\n'
            while IFS=$'\t' read -r source valid invalid expired future duplicate; do
                printf '# parse\t%s\t%s\t%s\t%s\t%s\t%s\n' "$source" "$valid" "$invalid" "$expired" "$future" "$duplicate"
            done < "$workdir/stats.tsv"
            printf 'IP\t规则\t次数\t阈值\t分组\n'
            cat "$candidates"
        } > "$dry_tmp" && mv "$dry_tmp" "$STATE_DIR/dry-run.tsv" || return 1
        dry_tmp=""
    else
        if declare -F rt_may_enforce >/dev/null; then rt_may_enforce || return 1; fi
        det_decide "$workdir" || return 1
        if declare -F rt_metrics_fact >/dev/null; then
            if [[ -n "${RT_RUN_DIR:-}" && -r "$RT_RUN_DIR/facts.tsv" ]]; then
                rt_metrics_fact candidates "$(awk -F '\t' '$2=="new_bans" {n=$3} END {print n+0}' "$RT_RUN_DIR/facts.tsv")"
            else rt_metrics_fact candidates 0; fi
        fi
    fi
    det_phase publishing || return 1
    if ! watch_publish "$( [[ "$dry_run" == 1 ]] && echo dry-run || echo formal )" "$WATCH_PENDING" "$WATCH_EVENTS"; then
        log_error "WATCH 保存失败，本轮观察结果未完整保存"
        return 1
    fi
    if ! det_scan_commit "$workdir"; then
        log_error "扫描游标提交失败；下轮将重读本轮数据"
        return 1
    fi
    lines=$(wc -l < "$workdir/recent.log")
    cnt=$(fw_count)
    log_info "完成 | 窗口内 $lines 行 | 当前封禁 IPv4=${cnt%:*} IPv6=${cnt#*:}"
)

# 只对标准化字段执行匹配，不再对整条原始日志运行 grep。
det_detect_all() {
    local wd="$1" category
    for category in 444 scan evilpath payload ua auth api apirate emptyua freq; do
        : > "$wd/ip_$category.txt" || return 1
    done
    SWIFTBAN_WORKDIR="$wd" SAFE_PATH="$SAFE_PATH" GIT_SAFE="$GIT_SAFE" \
    EVIL_PATH="$EVIL_PATH" EVIL_EXCLUDE="${EVIL_EXCLUDE:-}" \
    EVIL_PAYLOAD="$EVIL_PAYLOAD" EVIL_UA="$EVIL_UA" \
    LOGIN_PATH="$LOGIN_PATH" det_awk -F '\t' '
    function count(category,key) {counts[category SUBSEP key]++}
    BEGIN {
        # 配置正则在每行不变，统一预转小写，避免逐行重复转换。
        evilpath=tolower(ENVIRON["EVIL_PATH"])
        evilpath_x=tolower(ENVIRON["EVIL_EXCLUDE"])
        payload=tolower(ENVIRON["EVIL_PAYLOAD"])
        evilua=tolower(ENVIRON["EVIL_UA"])
        loginpath=tolower(ENVIRON["LOGIN_PATH"])
    }
    {
        ip=$2; status=$3; host=$5; uri=$6; ua=$7; ref=$8
        path=uri; sub(/\?.*$/,"",path)
        if(path ~ /^[A-Za-z][A-Za-z0-9+.-]*:\/\//) {
            sub(/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\/]*/,"",path)
            if(path=="") path="/"
        }
        lowpath=tolower(path)
        git=(path ~ ENVIRON["GIT_SAFE"])
        if(status=="444") count("444",ip)
        if((status=="404" || status=="400") && path !~ ENVIRON["SAFE_PATH"]) count("scan",ip)
        # EVIL_EXCLUDE 命中时豁免恶意路径计数；为空时短路跳过额外匹配。
        if(!git && lowpath ~ evilpath &&
           (evilpath_x=="" || lowpath !~ evilpath_x)) count("evilpath",ip)
        if(!git && host!="git.43tc.cn" &&
           (tolower(uri) ~ payload || (ua!="__SWIFTBAN_NOT_LOGGED__" && tolower(ua) ~ payload) ||
            (ref!="__SWIFTBAN_NOT_LOGGED__" && tolower(ref) ~ payload))) count("payload",ip)
        if(ua!="__SWIFTBAN_NOT_LOGGED__" && tolower(ua) ~ evilua) count("ua",ip)
        if((status=="401" || status=="403") && lowpath ~ loginpath) count("auth",ip)
        # 长度前缀避免域名、文件路径或 URI 中的分隔字符造成键碰撞。
        endpoint=length(host) ":" host uri
        count("api",ip " " endpoint)
        count("apirate",int($1/60) "|" ip "|" endpoint)
        if(ua!="__SWIFTBAN_NOT_LOGGED__" && (ua=="" || ua=="-")) count("emptyua",ip)
        count("freq",ip)
    }
    END {
        for(key in counts) {
            splitat=index(key,SUBSEP)
            category=substr(key,1,splitat-1)
            print counts[key],substr(key,splitat+1) > (ENVIRON["SWIFTBAN_WORKDIR"] "/ip_" category ".txt")
        }
    }' "$wd/recent.log" || return 1
    for category in 444 scan evilpath payload ua auth api apirate emptyua freq; do
        LC_ALL=C sort -rn "$wd/ip_$category.txt" > "$wd/sorted" &&
            mv "$wd/sorted" "$wd/ip_$category.txt" || return 1
    done
}

# 封禁决策
det_decide() {
    local wd="$1" mode="${2:-normal}" candidates="${3:-}" count rest ip endpoint minute

    _apply() {
        local file="$1" threshold="$2" fmt="$3" reason="$4"
        while read -r count rest; do
            [ -z "$rest" ] && continue
            if (( count >= threshold )); then
                case "$fmt" in
                    ip) local ip="$rest" ;;
                    ipuri) local ip="${rest%% *}" ;;
                    iprate) local ip="${rest#*|}"; ip="${ip%%|*}" ;;
                esac
                if [[ "$mode" == "dry" ]]; then
                    wl_is_whitelisted "$ip" && continue
                    fw_is_banned "$ip" && continue
                    log_info "[DRY-RUN] 将封禁 $ip | ${reason} ${count}次"
                    if [[ -n "$candidates" ]]; then
                        printf '%s\t%s\t%s\t%s\t%s\n' "$ip" "$reason" "$count" "$threshold" "$rest" >> "$candidates" || return 1
                    fi
                else
                    if [[ "$ip" == *:* ]] && ! fw_ipv6_chain_available; then
                        log_warn "IPv6 工具或防火墙链不可用，跳过 IPv6 自动封禁并继续处理 IPv4: $ip" || true
                        continue
                    fi
                    det_ban "$ip" "${reason} ${count}次" || return 1
                fi
            fi
        done < "$file"
    }

    _apply "${wd}/ip_444.txt"    "$LIMIT_444"    ip     "444攻击" || return 1
    _apply "${wd}/ip_scan.txt"   "$LIMIT_SCAN"   ip     "扫描探测" || return 1
    _apply "${wd}/ip_evilpath.txt" "$LIMIT_EVILPATH" ip "恶意路径" || return 1
    _apply "${wd}/ip_payload.txt" "$LIMIT_PAYLOAD" ip    "漏洞载荷" || return 1
    _apply "${wd}/ip_ua.txt"      "$LIMIT_UA"     ip     "可疑UA" || return 1
    _apply "${wd}/ip_auth.txt"    "$LIMIT_AUTH"   ip     "登录爆破" || return 1
    _apply "${wd}/ip_emptyua.txt" "$LIMIT_EMPTYUA" ip    "空UA" || return 1

    # 窗口内单接口总量同样可能来自共享 NAT，仅观察。
    while read -r count rest; do
        [[ -n "$rest" ]] || continue
        if (( count >= LIMIT_API )); then
            ip="${rest%% *}"; endpoint="${rest#* }"
            if ! wl_is_whitelisted "$ip" && ! fw_is_banned "$ip"; then
                watch_record "$ip" api "$count" "$LIMIT_API" "$WINDOW" "$endpoint" "-" || return 1
                log_warn "WATCH 单接口高频 $ip | ${count}次/${WINDOW}s | $endpoint" || true
            fi
        fi
    done < "${wd}/ip_api.txt"

    # 单IP单接口速率只告警，不单独封禁；共用NAT出口的请求可能来自多个用户。
    while read -r count rest; do
        [[ -n "$rest" ]] || continue
        if (( count >= LIMIT_API_RATE )); then
            ip="${rest#*|}"; ip="${ip%%|*}"
            endpoint="${rest#*|*|}"
            if ! wl_is_whitelisted "$ip" && ! fw_is_banned "$ip"; then
                minute="${rest%%|*}"
                watch_record "$ip" apirate "$count" "$LIMIT_API_RATE" 60 "$endpoint" "$minute" || return 1
                log_warn "WATCH 单IP单接口速率 $ip | ${count}次/分钟 | $endpoint" || true
            fi
        fi
    done < "${wd}/ip_apirate.txt"

    # 高频观察（仅记录）
    while read -r count ip; do
        if (( count >= LIMIT_HIGHFREQ )); then
            if ! fw_is_banned "$ip" && ! wl_is_whitelisted "$ip"; then
                watch_record "$ip" freq "$count" "$LIMIT_HIGHFREQ" "$WINDOW" "-" "-" || return 1
                log_info "WATCH 高频 $ip ${count}次/${WINDOW}s" || true
            fi
        fi
    done < "${wd}/ip_freq.txt"
}
