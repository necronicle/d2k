#!/bin/sh
# Быстрые ворота перед длинным прогоном ядра.
#
# Зачем: полный `make -C core check` идёт 25-40 минут, и почти все падения
# последних кругов были двух классов — несвязанные символы в тестовых и
# выпускных линковках и устаревшие ожидания в семантических тестах. Оба
# класса ловятся за минуты: собрать ВСЕ тестовые бинари (без запуска) и
# прогнать быстрые семантические тесты.
#
# Запуск: sh scripts/fast-gate.sh [--build-only]
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root" || exit 1
build_only=0
[ "${1:-}" = "--build-only" ] && build_only=1
fail=0

say() { printf '%s\n' "$*"; }

# 1. Обычные цели всех подсистем.
for d in core detect model datapath panel; do
    [ -d "$d" ] || continue
    if make -C "$d" all >/tmp/fastgate-$d.log 2>&1; then
        say "build $d: ok"
    else
        say "build $d: ПРОВАЛ (см. /tmp/fastgate-$d.log)"; fail=1
    fi
done

# 2. Собрать все тестовые бинари без запуска: цель `test_x` — это бинарь,
#    цель `test-x` — запуск. Собираем только первые.
bins=$(grep -hoE '^test_[A-Za-z0-9_]+:' core/Makefile datapath/Makefile model/Makefile panel/Makefile detect/Makefile 2>/dev/null |
       sed 's/:$//' | sort -u)
[ -n "$bins" ] || { say "тестовые цели не найдены"; exit 1; }
for d in core datapath model panel detect; do
    [ -d "$d" ] || continue
    # Датапат на этой машине не собирается: тесты ждут Linux (netlink,
    # SO_TIMESTAMP, st_mtim). Их линковку проверяет CI на Linux.
    if [ "$d" = datapath ] && [ "$(uname -s)" = Darwin ]; then
        say "link datapath: пропущено (Linux-только, проверяется в CI)"; continue
    fi
    list=""
    for b in $bins; do
        grep -qE "^$b:" "$d/Makefile" 2>/dev/null && list="$list $b"
    done
    [ -n "$list" ] || continue
    if make -k -C "$d" $list >/tmp/fastgate-link-$d.log 2>&1; then
        say "link $d: ok ($(echo $list | wc -w | tr -d ' ') бинарей)"
    else
        say "link $d: ПРОВАЛ (см. /tmp/fastgate-link-$d.log)"; fail=1
        grep -E "undefined symbol|Undefined symbols|error:" /tmp/fastgate-link-$d.log | head -5
    fi
done

[ "$build_only" = 1 ] && { say "итог сборки: $([ $fail = 0 ] && echo ok || echo ПРОВАЛ)"; exit $fail; }

# 3. Быстрые семантические тесты ядра (секунды-минуты каждый).
cd core || exit 1
for t in test_sched_gate test_sched_summary test_sched_clean test_sched_dns \
         test_preflight_mem test_ipfrag test_plantlv test_quic_strategy test_udp_runtime \
         test_shadow test_probe_plan test_quic_run_order test_quic_original_arms \
         test_dns_service test_newchain_sched test_groups test_groups_catalog test_httpsearch; do
    [ -x "./$t" ] || { say "нет бинаря $t"; fail=1; continue; }
    if ./"$t" >/tmp/fastgate-$t.log 2>&1; then
        say "$t: ok"
    else
        say "$t: ПРОВАЛ"; grep -E "ПРОВАЛ|FAIL|failures" /tmp/fastgate-$t.log | head -4; fail=1
    fi
done

say "итог: $([ $fail = 0 ] && echo ok || echo ПРОВАЛ)"
exit $fail
