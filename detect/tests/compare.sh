#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Source: https://github.com/necronicle/d2k
# When copying or porting substantial portions of this code,
# retain the copyright notice and the full MIT license text.

# compare.sh — приёмка ПЕРЕНОСА: эталон и C-порт обязаны дать один и тот же
# вердикт, стратегию и трассу на одной и той же цели.
#
# Запускать НА РОУТЕРЕ: сырые зонды требуют root и живой линии, а весь смысл
# сверки в том, что оба инструмента видят одну и ту же коробку. На маке
# сравнивать нечего — там сырого слоя нет вовсе.
#
# ТРИГГЕР ОБОИМ ОДИН. У эталона приветствие собирает crypto/tls (283 байта), у
# порта — снятый с живого браузера профиль (1534 байта). Это разные байты, и
# коробка на них реагирует по-разному: замер 14.09 на i.ytimg.com дал
# «seqovl-1» на приветствии эталона и «disorder» на браузерном — оба верны, но
# сверять на них АЛГОРИТМ нельзя. Поэтому триггер снимается один раз
# (--dump-trigger) и скармливается обоим шестнадцатеричной строкой.
#
# Из сверки исключено ТОЛЬКО время: оно не вывод. Число зондов сверяется.
#
# И ещё одно, названное поимённо: тексты ошибок берутся у libc, а эталон
# слинкован с glibc (Go), порт — с musl. На одном и том же EMSGSIZE они говорят
# «message too long» и «Message too large». Это разные СТРОКИ одного и того же
# кода ошибки, а не разное поведение, поэтому таблица ниже сводит их к коду —
# поимённо, а не общим sed'ом по слову «too»: общий заглушил бы настоящую
# разницу, если бы она когда-нибудь появилась.
# ЗАДАЧА 49: ТРАССА ПОЛНОГО ПЕРЕБОРА НАМЕРЕННО КОРОЧЕ ЭТАЛОНА. Эталон
# спрашивает badsum-x2-g20 и badsum-x2-g80 дважды и badsum-x7-g0 вслед за
# равным ему badsum-x7; d2k — нет (решение владельца 03.10: при единогласии
# повтор проваленной гипотезы исхода не меняет). Поэтому у эталона повторные
# строки этих трёх гипотез из трассы вырезаются (norm_ref), а число зондов
# сверяется только там, где эталон до них не дошёл; где дошёл — разница
# печатается как сведения (ровно 3 × повторов на зонд — ожидаемо).
set -e

Z2K=${Z2K:-/opt/sbin/z2k-detect}
D2K=${D2K:-/tmp/d2k-detect}
REPEATS=${REPEATS:-3}
# Каким приветствием снимать общий триггер. legacy (снятый TLS 1.2, 214 байт)
# нужен отдельно: на нём фальшивка шага 1 укладывается в один сегмент, то есть
# сверяется ТОТ ЖЕ путь отправки, что был до починки потолка сегмента. На
# modern (1538 байт) фальшивка уходит несколькими сегментами, и там сверяется
# уже почин­ка, а не эталонный путь.
HELLO=${HELLO:-modern}
# Байты контрольного зонда ЭТАЛОНА, снятые mishenью tests/sink.c (см. её шапку).
# Без них контроль у двух инструментов разный по происхождению, а он входит в
# замер: гипотезы с приманкой берут длину перекрытия равной его длине. Замер
# 14.09 на www.youtube.com разошёлся ровно здесь. Пустое значение допустимо —
# тогда сверка честно скажет, что контроль не общий.
CONTROL_HEX=${CONTROL_HEX:-/tmp/ref-control.hex}
OUT=${OUT:-/tmp/d2k-compare}

[ -x "$Z2K" ] || { echo "нет эталона: $Z2K"; exit 1; }
[ -x "$D2K" ] || { echo "нет порта: $D2K"; exit 1; }

mkdir -p "$OUT"
fails=0
total=0

# Время из строки «Зондов: N за ...» вырезаем, остальное сравниваем дословно.
norm() {
	sed -e 's/\(Зондов: *[0-9]*\) за [^ ]*/\1/' \
	    -e 's/message too long/EMSGSIZE/' \
	    -e 's/Message too large/EMSGSIZE/' \
	    -e 's/connection refused/ECONNREFUSED/' \
	    -e 's/Connection refused/ECONNREFUSED/' \
	    "$1"
}

# Повторные строки трёх дублей эталона — прочь; число зондов тогда
# заменяется пометкой, а сами числа печатаются отдельно (сведения).
norm_ref() {
	norm "$1" | awk '
		/^ *poison:badsum-x7-g0 / { dup = 1; next }
		/^ *poison:badsum-x2-g(20|80) / { if (seen[$1]++) { dup = 1; next } }
		{ lines[n++] = $0 }
		END { for (i = 0; i < n; i++) {
			l = lines[i]
			if (dup) sub(/Зондов: *[0-9]*/, "Зондов: (сведения)", l)
			print l } }'
}
norm_port() {
	if grep -q 'poison:badsum-x7-g0 ' "$2"; then
		norm "$1" | sed 's/Зондов: *[0-9]*/Зондов: (сведения)/'
	else
		norm "$1"
	fi
}

for target in "$@"; do
	total=$((total + 1))
	tag=$(echo "$target-$HELLO" | tr ':/' '__')
	hex="$OUT/$tag.hex"
	"$D2K" classify "$target" --hello "$HELLO" --dump-trigger > "$hex"

	ctl=""
	if [ -s "$CONTROL_HEX" ]; then
		ctl="--control-raw $(cat "$CONTROL_HEX")"
	else
		echo "  ВНИМАНИЕ: $CONTROL_HEX пуст — контроль НЕ общий, расхождения по приманке ожидаемы"
	fi

	# Строго по очереди: два замера одновременно делят диапазон исходных портов
	# и правила подавления ядерного RST, и уборщик одного закрывает рот ядру у
	# другого. Такой прогон врёт молча.
	"$Z2K" classify -raw "$(cat "$hex")" -repeats "$REPEATS" "$target" > "$OUT/$tag.z2k" 2>&1 || true
	# shellcheck disable=SC2086
	"$D2K" classify "$target" --raw "$(cat "$hex")" $ctl --repeats "$REPEATS" > "$OUT/$tag.d2k" 2>&1 || true

	norm_ref "$OUT/$tag.z2k" > "$OUT/$tag.z2k.n"
	norm_port "$OUT/$tag.d2k" "$OUT/$tag.z2k" > "$OUT/$tag.d2k.n"
	if grep -q 'Зондов: (сведения)' "$OUT/$tag.z2k.n"; then
		echo "  сведения: зондов эталон $(sed -n 's/^Зондов: *\([0-9]*\).*/\1/p' "$OUT/$tag.z2k")," \
		     "порт $(sed -n 's/^Зондов: *\([0-9]*\).*/\1/p' "$OUT/$tag.d2k") (дубли эталона не спрашиваются)"
	fi
	if diff -u "$OUT/$tag.z2k.n" "$OUT/$tag.d2k.n" > "$OUT/$tag.diff" 2>&1; then
		echo "СОВПАЛО   $target — $(sed -n 's/^Вердикт: *//p' "$OUT/$tag.d2k")"
	else
		fails=$((fails + 1))
		echo "РАСХОДИТСЯ $target:"
		cat "$OUT/$tag.diff"
	fi
done

echo "---"
if [ "$fails" -eq 0 ]; then
	echo "перенос: совпало $total из $total"
	exit 0
fi
echo "перенос: РАСХОЖДЕНИЙ $fails из $total"
exit 1
