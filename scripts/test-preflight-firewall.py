#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Source: https://github.com/necronicle/d2k
# When copying or porting substantial portions of this code,
# retain the copyright notice and the full MIT license text.

"""Interpret emitted preflight rule contracts; no sockets or host firewall.

Rules are produced by the real S99 functions against the stateful shell double.
This checks queue/clear/NAT semantics and mask preservation. Kernel NAT tuple
allocation remains a field check; this interpreter cannot establish it.
"""
import ipaddress
import re
import shlex
import sys
from pathlib import Path

root = Path(sys.argv[1])
BIT, RELEASE, RECORD = 0x08000000, 0x04000000, 0x10000000
QUEUE_NUM = 2000
NFT_PACKETS_MAX = (1 << 64) - 1
NFT_PACKET_RANGE = r'ct (original|reply) packets (\d+)-(\d+)\b'

def addr_match(spec, addr):
    """CIDR или одиночный адрес из правила против адреса фикстуры."""
    try:
        return ipaddress.ip_address(addr) in ipaddress.ip_network(spec, strict=False)
    except ValueError:
        return False

def ends(packet):
    """Кто где. По умолчанию фикстура — LAN-клиент 10.0.0.2 к серверу
    203.0.113.7:443 (TEST-NET-3), в ответе концы меняются местами. Адреса
    важны с тех пор, как локальные исключения стали проверяемыми: ответ
    сервера адресован локальному клиенту, и «назначение локальное» верно для
    каждого ответа."""
    original = packet['direction'] == 'original'
    src = packet.get('src') or ('10.0.0.2' if original else '203.0.113.7')
    dst = packet.get('dst') or ('203.0.113.7' if original else '10.0.0.2')
    return src, dst

def markmatch(value, expr):
    bits = expr.split('/')
    mask = int(bits[1], 0) if len(bits) == 2 else 0xffffffff
    return value & mask == int(bits[0], 0)

def ipt(chain, packet, depth=0):
    assert depth < 8, 'rule loop'
    for line in (root / 'iptables' / 'mangle' / chain).read_text().splitlines():
        a = shlex.split(line)
        match = True
        for opt, field in [('--mark', 'mark')]:
            if opt in a:
                idx = a.index(opt)
                value = packet['ct'] if a[idx-1] == 'connmark' else packet[field]
                match &= markmatch(value, a[idx+1])
        if '-p' in a:
            match &= a[a.index('-p')+1] == 'tcp'
        if '--ctdir' in a:
            match &= a[a.index('--ctdir')+1].lower() == packet['direction']
        # Адреса проверяются по-настоящему: иначе исключение локального адреса
        # нельзя отличить от его отсутствия, а «публичный адрес по-прежнему
        # обрабатывается» не проверяется вовсе.
        src, dst = ends(packet)
        if '-s' in a:
            match &= addr_match(a[a.index('-s')+1], src)
        if '-d' in a:
            match &= addr_match(a[a.index('-d')+1], dst)
        # --dst-type, --ctstate, --u32 и --tcp-flags зависят от состояния ядра
        # (маршрут, conntrack, байты потока): фикстура их не изображает.
        if any(x in a for x in ['--dst-type', '--ctstate', '--u32', '--tcp-flags']):
            match = False
        for ports in ['--dports', '--sports']:
            if ports in a and a[a.index(ports)+1] != '0:65535':
                match = False
        if '--connbytes' in a:
            lo, hi = a[a.index('--connbytes')+1].split(':')
            match &= int(lo or 0) <= packet['count'] and (not hi or packet['count'] <= int(hi))
        if not match:
            continue
        target = a[a.index('-j')+1]
        if target == 'CONNMARK':
            value, mask = map(lambda x:int(x,0), a[a.index('--set-xmark')+1].split('/'))
            packet['ct'] = packet['ct'] & ~mask ^ value
        elif target == 'MARK':
            value, mask = map(lambda x:int(x,0), a[a.index('--set-xmark')+1].split('/'))
            packet['mark'] = packet['mark'] & ~mask ^ value
        elif target == 'NFQUEUE':
            packet['queue'] = int(a[a.index('--queue-num')+1])
            packet['bypass'] = '--queue-bypass' in a
            return target
        elif target in ['ACCEPT', 'DROP', 'RETURN']:
            return target
        else:
            result = ipt(target, packet, depth+1)
            if result != 'RETURN':
                return result
    return 'RETURN'

def nft_chain(chain):
    text = (root / 'nft.rules').read_text()
    body = re.search(r'chain '+chain+r' \{\n(.*?)\n\s*\}', text, re.S)
    assert body, 'missing nft chain '+chain
    return [line.strip() for line in body[1].splitlines()]

def nft_addr_match(line, src, dst):
    """Правило nft по адресу: подходит ли оно фикстуре. None — правило не про
    адрес (его разбирает остальной код)."""
    m = re.fullmatch(r'(ip6?) (saddr|daddr) (\{[^}]*\}|\S+) return', line)
    if not m:
        return None
    family, side, spec = m[1], m[2], m[3]
    addr = src if side == 'saddr' else dst
    try:
        want_v6 = ipaddress.ip_address(addr).version == 6
    except ValueError:
        return False
    if (family == 'ip6') != want_v6:
        return False
    for item in spec.strip('{} ').split(','):
        if addr_match(item.strip(), addr):
            return True
    return False

def nft(chain, packet, depth=0):
    src, dst = ends(packet)
    for line in nft_chain(chain):
        # Фикстура: только ACK, без DNS, DNAT, ICMP, UDP и флагов TCP.
        if not line or any(x in line for x in ['type ', 'broadcast', 'dnat', 'icmp', 'udp', 'tcp flags']):
            continue
        if line.startswith('ip ') or line.startswith('ip6 '):
            # Только правила, состоящие из одного адреса: у остальных (канал
            # установки с портом) есть условия, которых фикстура не изображает.
            by_addr = nft_addr_match(line, src, dst)
            if by_addr is None or not by_addr:
                continue
            return 'RETURN'
        if 'th dport' in line or 'th sport' in line:
            if '{ 0-65535 }' not in line:
                continue
        if 'ct direction original' in line and packet['direction'] != 'original': continue
        if 'ct direction reply' in line and packet['direction'] != 'reply': continue
        m = re.search(NFT_PACKET_RANGE, line)
        if m and not (m[1] == packet['direction'] and int(m[2]) <= packet['count'] <= int(m[3])):
            continue
        m = re.search(r'meta mark (0x[0-9a-f]+) (ct|queue|return|jump|drop)',line)
        if m and packet['mark'] != int(m[1],16): continue
        m = re.search(r'(meta|ct) mark & (0x[0-9a-f]+) (==|!=) (0x[0-9a-f]+|0)',line)
        if m:
            eq = (packet['mark' if m[1]=='meta' else 'ct'] & int(m[2],16)) == int(m[4],0)
            if eq != (m[3]=='=='): continue
        if 'ct mark set ct mark |' in line: packet['ct'] |= int(line.split('|')[-1].split()[0],0)
        if 'ct mark set ct mark &' in line: packet['ct'] &= int(line.split('&')[-1].split()[0],0)
        if 'meta mark set meta mark |' in line: packet['mark'] |= int(line.split('|')[-1].split()[0],0)
        if 'meta mark set meta mark &' in line: packet['mark'] &= int(line.split('&')[-1].split()[0],0)
        m = re.fullmatch(r'meta mark set (0x[0-9a-f]+)', line)
        if m: packet['mark'] = int(m[1], 16)
        if 'jump ' in line:
            result=nft(line.split('jump ')[1].split()[0],packet,depth+1)
            if result != 'RETURN': return result
        if 'queue ' in line:
            packet['queue'] = int(re.search(r'queue num (\d+)',line)[1])
            packet['bypass'] = 'bypass' in line
            return 'NFQUEUE'
        if line.endswith('return'): return 'RETURN'
        if line.endswith('accept'): return 'ACCEPT'
        if line.endswith('drop'): return 'DROP'
    return 'RETURN'

def tcp_window_end(backend, chain, direction):
    if backend == 'iptables':
        ports = '--dports' if direction == 'original' else '--sports'
        pattern = (
            rf'-p tcp -m conntrack --ctdir {direction.upper()} -m multiport {ports} 0:65535 '
            rf'-m connbytes --connbytes [0-9]*:([0-9]*) --connbytes-dir {direction} '
            r'--connbytes-mode packets -j NFQUEUE\b'
        )
        rules = (root / 'iptables' / 'mangle' / chain).read_text().splitlines()
    else:
        ports = 'dport' if direction == 'original' else 'sport'
        pattern = (
            rf'meta l4proto tcp ct direction {direction} th {ports} \{{ 0-65535 \}} '
            rf'ct {direction} packets [0-9]+-([0-9]*) queue\b'
        )
        rules = nft_chain(chain)
    for rule in rules:
        match = re.match(pattern, rule)
        if match:
            upper = int(match[1] or 0)
            assert 0 < upper < NFT_PACKETS_MAX, (
                f'{backend}/{chain}: нужна конечная ненулевая верхняя граница обычного окна TCP: {rule}'
            )
            return upper
    raise AssertionError(f'{backend}/{chain}: не найдено правило обычного окна TCP ({direction})')

# Preflight ставит пакеты в очередь по биту соединения, обычное окно TCP —
# по счётчику пакетов. Номера пакетов для проверок выводим из правил обоих направлений.
backends = [('iptables',ipt,'D2K_OUT','D2K_IN'),('nft',nft,'out','in_rules')]
late_counts = {}
for backend, run, out, incoming in backends:
    for chain,direction in [(out,'original'),(incoming,'reply')]:
        upper = tcp_window_end(backend, chain, direction)
        late = upper + 1
        late_counts[backend, chain] = late
        p={'mark':0,'ct':BIT|0x40,'direction':direction,'count':late}
        assert run(chain,p)=='NFQUEUE', (backend,chain,'preflight_bit_queues_past_connbytes')
        for foreign in (RELEASE, RELEASE|0x1234, RELEASE|0x132, RELEASE|0x133):
            p={'mark':foreign,'ct':BIT|0x40,'direction':direction,'count':late}
            assert run(chain,p)=='NFQUEUE' and p['ct']==BIT|0x40 and p['mark']==foreign, (backend,chain,'foreign mark must not enter preflight cleanup',p)
        p={'mark':RELEASE|0x32,'ct':BIT|0x40,'direction':direction,'count':late}
        assert run(chain,p)=='ACCEPT' and p['ct']==0x40 and p['mark']==0x31, (backend,chain,'exact SYN release',p)
        for count in (2, upper):
            packet = {'mark':0,'ct':p['ct'],'direction':direction,'count':count}
            assert run(chain,packet)=='NFQUEUE' and packet['queue']==QUEUE_NUM and packet['bypass'] is True, (
                backend,chain,'released flow must use the ordinary TCP queue inside the window',packet
            )
        packet = {'mark':0,'ct':p['ct'],'direction':direction,'count':late}
        assert run(chain,packet) in ('RETURN', 'ACCEPT'), (
            backend,chain,'released flow must pass without queueing past the TCP window',packet
        )
    for mark,want in [(0x2d,False),(0x31,True)]:
        p={'mark':mark,'ct':0x40,'direction':'original','count':late_counts[backend, out]}
        assert run(out,p)=='RETURN'
        assert bool(p['ct']&BIT)==want, (backend,'fake_mark_does_not_set_bit',p)
    for mark,want in [(0x32,'ACCEPT'),(0x33,'DROP')]:
        p={'mark':mark,'ct':BIT|0x40,'direction':'original','count':late_counts[backend, out]}
        assert run(out,p)=='NFQUEUE', (backend,'cleanup request never queued')
        p['mark'] |= RELEASE # NF_REPEAT from the daemon
        assert run(out,p)==want and p['ct']==0x40, (backend,'repeat request',p)
        if mark==0x32: assert p['mark']==0x31, 'returned SYN must match NAT without setting watch again'
    print('PASS:',backend,'preflight_bit_queues_past_connbytes / preflight_bit_cleared_by_repeat_mark / fake_mark_does_not_set_bit')

nat=(root/'iptables'/'nat'/'POSTROUTING').read_text()
assert '-p tcp -m mark --mark 0x31 -j MASQUERADE' in nat, 'own_raw_syn_gets_nat iptables'
assert 'meta nfproto ipv4 meta l4proto tcp meta mark 0x31 masquerade' in (root/'nft.rules').read_text(), 'own_raw_syn_gets_nat nft'
print('PASS: own_raw_syn_gets_nat (rule contract, not kernel NAT allocation)')

# The first replaced ClientHello returns to the hook with a temporary skb bit.
# It must activate one conntrack flow, consume the temporary bit and stop.
# Every later segment, in both directions and beyond connbytes, must carry
# the temporary bit into NFQUEUE so d2kd translates TCP coordinates.
for backend, run, out, incoming in backends:
    if backend == 'nft':
        assert 'record_activate' not in (root/'nft.rules').read_text()
        continue
    p={'mark':RECORD|0x40,'ct':0x80,'direction':'original','count':late_counts[backend, out]}
    assert run(out,p)=='ACCEPT' and p['ct']==RECORD|0x80 and p['mark']==0x40, (backend,'record activation',p)
    for chain,direction in [(out,'original'),(incoming,'reply')]:
        p={'mark':0x40,'ct':RECORD|0x80,'direction':direction,'count':late_counts[backend, chain]}
        assert run(chain,p)=='NFQUEUE' and p['mark']==RECORD|0x40, (backend,chain,'record full flow',p)
        assert p['queue'] == (QUEUE_NUM ^ 32768) and not p['bypass'], (backend,chain,'strict record queue',p)
    p={'mark':0x40,'ct':0x80,'direction':'original','count':late_counts[backend, out]}
    assert run(out,p)!='NFQUEUE', (backend,'ordinary late flow should not be queued',p)
    print('PASS:',backend,'TLS record activation / bidirectional full flow')

# ЛОКАЛЬНЫЕ АДРЕСА НЕ ОБРАБАТЫВАЮТСЯ (поле 05.12.2026: панель держала
# «измеряем продолжение потока» для 172.17.0.1:41641 — docker-мост с
# Tailscale). Поток, у которого ОБА конца в локальной сети, не выходит наружу:
# ни одна его сторона не должна попасть в очередь. Исключение стоит в каждой
# цепочке на своём конце (D2K_OUT — назначение, D2K_IN — источник), поэтому
# проверяются оба направления.
#
# Публичный адрес при этом обязан обрабатываться по-прежнему: исключение,
# которое съело весь обход, — это не починка.
LOCAL4 = ['172.17.0.1', '192.168.1.10', '10.1.2.3', '100.64.0.5', '169.254.1.1']
LOCAL6 = ['fd00::1', 'fe80::1']
PUBLIC = '203.0.113.7'
CLIENT4, CLIENT6 = '192.168.1.50', 'fd12::50'
for backend, run, out, incoming in backends:
    for chain, direction in [(out, 'original'), (incoming, 'reply')]:
        for local in LOCAL4:
            src, dst = (CLIENT4, local) if direction == 'original' else (local, CLIENT4)
            packet = {'mark': 0, 'ct': 0x40, 'direction': direction, 'count': 2,
                      'src': src, 'dst': dst}
            assert run(chain, packet) != 'NFQUEUE', (
                backend, chain, 'локальный поток ушёл в очередь', local, direction)
        src, dst = ((CLIENT4, PUBLIC) if direction == 'original' else (PUBLIC, CLIENT4))
        packet = {'mark': 0, 'ct': 0x40, 'direction': direction, 'count': 2,
                  'src': src, 'dst': dst}
        assert run(chain, packet) == 'NFQUEUE', (
            backend, chain, 'публичная цель перестала попадать в очередь', direction)
    if backend == 'nft':  # IPv6-цепочка iptables — свой семейный набор, здесь только nft
        for local in LOCAL6:
            packet = {'mark': 0, 'ct': 0x40, 'direction': 'original', 'count': 2,
                      'src': CLIENT6, 'dst': local}
            assert run(out, packet) != 'NFQUEUE', (
                backend, out, 'локальный IPv6-поток ушёл в очередь', local)
    print('PASS:', backend, 'local4/local6 never queued, public target still queued')
