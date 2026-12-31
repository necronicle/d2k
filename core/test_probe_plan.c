/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* props.c uses clock_gettime. Select POSIX before the first system header. */
#define _POSIX_C_SOURCE 200809L

/* The pre-unification schedule is a frozen compatibility oracle.
 * Include the property catalog itself, as detect/test_repeats.c does: new
 * questions automatically enter this test without a second handwritten list. */
#include "d2k_compose.h"
#include "d2k_wire.h"
#include "d2k_tls_record_boundary.h"
#include "d2k_plantlv.h"
#include "d2k_plan.h"
#include "d2k_detect.h"
#include "../detect/props.c"
#include <stdio.h>
#include <string.h>

int d2k_arm_from_poison(const d2k_poison *, d2k_arm *, char *, size_t);
/* Scheduler reporting is unrelated to the pure bridge conversion. */
d2k_run_cache *d2k_sched_measure_cache(void) { return NULL; }
void d2k_sched_measure_trace(const char *line) { (void)line; }
void d2k_sched_progress_note(const char *q, int pass, int fail) {
    (void)q; (void)pass; (void)fail;
}
#ifndef D2K_SEND_MAX
#include "../detect/tests/legacy_sends.h"
#endif
static unsigned failures, cases, skipped;
#define BASE 10000u
#define REQUIRE(c) do { if (!(c)) { \
    fprintf(stderr, "%s len=%zu sni=%d:%d line=%d: %s\n", p.name, tr->len, \
            tr->sni_off, tr->sni_len, __LINE__, #c); failures++; goto done; \
} } while (0)

static void run_case(d2k_poison p, const d2k_trigger *tr, const uint8_t *decoy, size_t dn) {
    d2k_arm a;
    d2k_arm_input in = {0};
    d2k_sends sends;
    d2k_plan *plan = NULL;
    d2k_actions out = {0};
    d2k_pkt pkt = {0};
    uint8_t fake[2 * D2K_TRIGGER_MAX], seg[D2K_TRIGGER_MAX + 4096];
    uint8_t tlv[D2K_PLAN_TLV_MAX];
    char text[8192], err[200];
    size_t tn = 0, index = 0;
    /* C uses the recovered field program, not the historical padded fake.
       Its full text/TLV check is below; test_raw compares actual IP/TCP bytes
       at the probe sendto boundary against RX-plan execution. */
    if (!strcmp(p.name, "white-hello-ts")) return;
    /* Границы TLS-записей — не запись POISON: у вопроса свой зонд
       (d2k_raw_probe_tlsrec_family), план-пустышка моста к нему не относится. */
    if (!strcmp(p.name, "tlsrec")) return;
    /* Правка формы фальшивки (tlsmod) требует настоящего TLS 1.3
       приветствия на входе; здесь приманка — синтетические байты. Падение
       apply на ней проверяет сам datapath/test_plan_apply.c, а сборку плана с
       tlsmod=rnd/rnd,fresh проверяет отдельный блок ниже. */
    if (p.tls_mod) { skipped++; return; }
    if (p.decoy_hello) { p.decoy = decoy; p.decoy_len = dn; }
    if (p.seqovl_exact) { p.seqovl = (int)dn; }
    int bridge_rc = d2k_arm_from_poison(&p, &a, err, sizeof err);
    /* MD5 is now required to traverse the complete measured-plan path. */
    REQUIRE(!(p.md5 || p.md5_ts) || bridge_rc == 0);
    /* oob (срочный байт) выражается планом «oob sni_middle 0f» и исполняется
       датапатом (поле 10.10.2026): мост обязан его принять, а не отвергнуть. */
    REQUIRE(!p.oob || bridge_rc == 0);
    if (bridge_rc == -1) {
        if (cases == 0) { printf("skip %s: %s\n", p.name, err); }
        skipped++; return;
    }
    /* oob ставит URG-байт в середину ИМЕНИ: без имени в приветствии плана нет
       (как перекрытие до конца имени). Для безымянного входа — пропуск. */
    if (p.oob && (tr->sni_len <= 1 || tr->sni_off <= 0)) { skipped++; return; }
    /* Якорные разрезы имени (приёмы zapret2/byedpi, 14.12.2026) без имени
       в приветствии не выражаются — тот же пропуск безымянного входа. */
    if ((p.split_sni_mid || p.split_sni_start) &&
        (tr->sni_len <= 1 || tr->sni_off <= 0)) { skipped++; return; }
    in.trigger_len = tr->len; in.sni_off = tr->sni_off; in.sni_len = tr->sni_len;
    /* No decoy pointer means padding, including non-hello overlap probes. */
    in.decoy_len = p.decoy_len;
    if (p.decoy_len) { memcpy(in.decoy, p.decoy, p.decoy_len); }
    /* Larger triggers do not expand the existing owned-overlap contract.
       A non-representable overlap must refuse, not clamp its measured bytes. */
    if ((unsigned)p.seqovl > D2K_ARM_DECOY_MAX) {
        REQUIRE(d2k_arm_plan_measured(&a, &in, text, sizeof text) == -1);
        skipped++; goto done;
    }
    REQUIRE(d2k_poison_sends(tr, &p, fake, sizeof fake, seg, sizeof seg, &sends) == 0);
    REQUIRE(d2k_arm_plan_measured(&a, &in, text, sizeof text) == 0);
    { int trc = d2k_plan_text_to_tlv(text, tlv, sizeof tlv, &tn, err, sizeof err);
      if (trc != 0) { fprintf(stderr, "tlv-err %s: %s\ntext:\n%s\n", p.name, err, text); }
      REQUIRE(trc == 0); }
    { int lrc = d2k_plan_load(tlv, tn, &plan, err, sizeof err);
      if (lrc != 0) { fprintf(stderr, "load-err %s: %s\n", p.name, err); }
      REQUIRE(lrc == 0); }
    pkt.seq = BASE; pkt.payload = tr->payload; pkt.payload_len = tr->len;
    pkt.have_sni = tr->sni_len > 0; pkt.sni_off = tr->sni_off; pkt.sni_len = tr->sni_len;
    { int arc = d2k_plan_apply(plan, NULL, &pkt, &out);
      if (arc != 0) { fprintf(stderr, "apply-refuse %s: %s\n", p.name,
                              out.refuse_why ? out.refuse_why : "?"); }
      REQUIRE(arc == 0); }
    REQUIRE(out.fate == D2K_ORIG_DROP);
    for (size_t i = 0; i < sends.n; i++) {
        const d2k_send *s = &sends.v[i];
        for (size_t off = 0; off < s->len; ) {
            size_t n = s->len - off;
            if (n > D2K_ARM_SEGMENT_MAX) { n = D2K_ARM_SEGMENT_MAX; }
            REQUIRE(index < out.n);
            const d2k_emit *e = &out.v[index++];
            /* Зеркало порчи: план обязан нести РОВНО те биты, что описаны в
               гипотезе — ни больше (иначе исполнение разойдётся с замером),
               ни меньше. tcp_ts_up добавлен 23.10.2026 отдельной осью. */
            unsigned flags = (s->poison.badsum ? D2K_POISON_BADSUM : 0) |
                (s->poison.tcp_ts ? D2K_POISON_TCPTS_BACK : 0) |
                (s->poison.tcp_ts_up ? D2K_POISON_TS_UP : 0) |
                (s->poison.ip_id_zero ? D2K_POISON_IPID_ZERO : 0) |
                (s->poison.md5 ? D2K_POISON_MD5 : 0) |
                (s->poison.md5_ts ? D2K_POISON_MD5_TS : 0) |
                (s->poison.noack ? D2K_POISON_NOACK : 0) |
                (s->poison.hopbyhop ? D2K_POISON_HOPBYHOP : 0);
            unsigned flags2 = (s->poison.destopt ? D2K_POISON2_DESTOPT : 0);
            REQUIRE(e->seq == (uint32_t)(BASE + s->seq_off + (int64_t)off));
            REQUIRE(e->seq_shift == s->poison.seq_shift);
            REQUIRE(e->kind == (s->kind == D2K_SEND_FAKE ? D2K_EMIT_FAKE : D2K_EMIT_PAYLOAD));
            REQUIRE(e->wire_profile == D2K_WIRE_DETECT_TCP);
            REQUIRE(e->urgent == (s->kind == D2K_SEND_URG));
            REQUIRE(e->poison == flags && e->poison2 == flags2 && e->ttl == s->poison.ttl);
            REQUIRE(e->delay_us == (off ? 0u : (unsigned)s->delay_ms * 1000u));
            REQUIRE(e->pre_len + e->len == n);
            REQUIRE(!e->pre_len || memcmp(e->pre, s->bytes + off, e->pre_len) == 0);
            REQUIRE(!e->len || memcmp(e->bytes, s->bytes + off + e->pre_len, e->len) == 0);
            off += n;
        }
    }
    REQUIRE(index == out.n);
    /* tail_ms is a wait before reading, with no subsequent wire send. */
done:
    d2k_actions_free(&out); d2k_plan_free(plan);
}

int main(void) {
    static const size_t lengths[] = {512, 1400, 1401, 2048, 2049, D2K_TRIGGER_MAX};
    uint8_t decoy[681];
    int np;
    const d2k_poison *ps = d2k_poisons(&np);
    for (size_t i = 0; i < sizeof decoy; i++) { decoy[i] = (uint8_t)(i * 23 + 5); }
    for (size_t k = 0; k < sizeof lengths / sizeof lengths[0]; k++) {
        for (int named = 0; named < 2; named++) {
            d2k_trigger tr = {0};
            tr.len = lengths[k]; tr.sni_off = named ? (int)tr.len / 3 : 0;
            tr.sni_len = named ? 11 : 0;
            for (size_t i = 0; i < tr.len; i++) { tr.payload[i] = (uint8_t)(i * 13 + 3); }
            tr.payload[0] = 0x16; tr.payload[1] = 3; tr.payload[2] = 1;
            tr.payload[3] = (uint8_t)((tr.len - 5) >> 8); tr.payload[4] = (uint8_t)(tr.len - 5);
            tr.payload[5] = 1; tr.payload[6] = 0;
            tr.payload[7] = (uint8_t)((tr.len - 9) >> 8); tr.payload[8] = (uint8_t)(tr.len - 9);
            for (int i = 0; i < np; i++) { run_case(ps[i], &tr, decoy, sizeof decoy); }
            prop_probe pp[PROP_QUESTIONS]; int nq = prop_probes(pp, PROP_QUESTIONS);
            for (int i = 0; i < nq; i++) {
                if (pp[i].set == SET_OVERLAP_SNI) {
                    if (!named) { continue; }
                    pp[i].p.seqovl = tr.sni_off + tr.sni_len;
                }
                run_case(pp[i].p, &tr, decoy, sizeof decoy);
            }
            cases++;
        }
    }
    /* СОСТАВНОЙ ПЛАН СЕМЕЙСТВА C СОБИРАЕТСЯ И ИСПОЛНЯЕТСЯ (поле 10.10.2026).
       Вопрос «ECH-приветствие под меткой» обязан дать ровно plan-680fbe00:
       fake под меткой времени, серия ×8, разрез настоящего приветствия +2,
       прямой порядок. Здесь сравниваются весь текст, TLV и каталожный ID;
       detect/test_raw.c независимо сравнивает полные runtime-пакеты. */
    {
        prop_probe pp[PROP_QUESTIONS];
        int nq = prop_probes(pp, PROP_QUESTIONS), found = 0, i;
        d2k_trigger tr = {0};
        tr.len = 1400; tr.sni_off = 466; tr.sni_len = 11;
        for (size_t j = 0; j < tr.len; j++) { tr.payload[j] = (uint8_t)(j * 13 + 3); }
        tr.payload[0] = 0x16; tr.payload[1] = 3; tr.payload[2] = 1;
        for (i = 0; i < nq; i++) {
            d2k_poison p = pp[i].p;
            d2k_arm a;
            d2k_arm_input in = {0};
            char text[8192], err[200];
            if (strcmp(p.name, "white-hello-ts") != 0) { continue; }
            found = 1;
            p.decoy = decoy; p.decoy_len = sizeof decoy;
            in.trigger_len = tr.len; in.sni_off = tr.sni_off; in.sni_len = tr.sni_len;
            in.decoy_len = p.decoy_len; memcpy(in.decoy, p.decoy, p.decoy_len);
            if (d2k_arm_from_poison(&p, &a, err, sizeof err) != 0) {
                printf("семейство C: мост отверг приём: %s\n", err); failures++; break;
            }
            if (d2k_arm_plan_measured(&a, &in, text, sizeof text) != 0) {
                printf("семейство C: план не собрался\n"); failures++; break;
            }
            {
                char expected[8192];
                uint8_t got_tlv[D2K_PLAN_TLV_MAX], want_tlv[D2K_PLAN_TLV_MAX];
                size_t got_n = 0, want_n = 0;
                /* Real ECH seed: the complete serialized program, including ID. */
                if (d2k_white_decoy_hello("hcaptcha.com", in.decoy, sizeof in.decoy,
                                         &in.decoy_len) ||
                    d2k_arm_plan_measured(&a, &in, text, sizeof text) ||
                    d2k_rx_volume_plan(0, D2K_SHAPE_MODERN, 0, expected, sizeof expected) ||
                    d2k_plan_text_to_tlv(text, got_tlv, sizeof got_tlv, &got_n, err, sizeof err) ||
                    d2k_plan_text_to_tlv(expected, want_tlv, sizeof want_tlv, &want_n, err, sizeof err) ||
                    strcmp(text, expected) || got_n != want_n || memcmp(got_tlv, want_tlv, got_n)) {
                    fprintf(stderr, "семейство C: arm != plan-680fbe00 (text/TLV)\n"); failures++;
                }
                uint64_t hash = 1469598103934665603ULL;
                for (const char *c = text; *c; c++) { hash ^= (unsigned char)*c; hash *= 1099511628211ULL; }
                if ((uint32_t)hash != 0x680fbe00u) {
                    fprintf(stderr, "семейство C: неверный ID plan-%08x\n", (unsigned)(uint32_t)hash); failures++;
                }
            }
            if (!strstr(text, "poison 1 tcpts")) { printf("семейство C: нет «poison 1 tcpts»\n"); failures++; }
            if (!strstr(text, "fake payload=1 poison=1 repeats=8")) {
                printf("семейство C: нет серии ×8\n"); failures++;
            }
            if (!strstr(text, "split payload_start +2")) { printf("семейство C: нет разреза +2\n"); failures++; }
            if (!strstr(text, "order forward")) { printf("семейство C: нет прямого порядка\n"); failures++; }
        }
        if (!found) { printf("семейство C: вопрос «white-hello-ts» не найден\n"); failures++; }
    }
    /* ПРИЁМЫ zapret2/byedpi (14.12.2026): намеренные гипотезы собираются в
       ту же программу, что задумана, а не в похожую. Проверяется текст
       плана: якоря разрезов, порядок, порча и число копий. */
    {
        static const struct {
            const char *name;
            const char *must[6];
            const char *forbid;
        } zc[] = {
            { "fake+multisplit-1+mid+md5-x11",
              { "split payload_start +1", "split sni_middle +0", "poison 1 md5",
                "repeats=11", "order forward", "wire detect-tcp-v1" }, NULL },
            { "fake+multidisorder-mid+md5+badseq-x6",
              { "split sni_middle +0", "poison 1 md5", "seqshift=-66000",
                "repeats=6", "order reverse", NULL }, "split payload_start +1" },
            { "hostfakesplit-1+mid+md5-x6",
              { "split sni_start +0", "split sni_middle +0", "poison 1 md5",
                "repeats=6", "order forward", NULL }, NULL },
            { "split-2", { "split payload_start +2", "order forward", NULL },
              "pace " },
            { "frag-by-sni", { "split sni_start +0", "order forward", NULL }, NULL },
        };
        uint8_t d2[681];
        for (size_t i = 0; i < sizeof d2; i++) { d2[i] = (uint8_t)(i * 7 + 1); }
        d2k_trigger ztr = {0};
        ztr.len = 1400; ztr.sni_off = 466; ztr.sni_len = 11;
        for (size_t j = 0; j < ztr.len; j++) { ztr.payload[j] = (uint8_t)(j * 13 + 3); }
        for (size_t k = 0; k < sizeof zc / sizeof zc[0]; k++) {
            const d2k_poison *zp = NULL;
            for (int i = 0; i < np; i++) {
                if (strcmp(ps[i].name, zc[k].name) == 0) { zp = &ps[i]; break; }
            }
            if (!zp) {
                fprintf(stderr, "zapret-приём «%s» не найден в списке гипотез\n", zc[k].name);
                failures++; continue;
            }
            d2k_poison p = *zp;
            if (p.decoy_hello) { p.decoy = d2; p.decoy_len = sizeof d2; }
            d2k_arm za;
            d2k_arm_input zin = {0};
            char ztext[8192], zerr[200];
            if (d2k_arm_from_poison(&p, &za, zerr, sizeof zerr) != 0) {
                fprintf(stderr, "%s: мост отверг: %s\n", zc[k].name, zerr);
                failures++; continue;
            }
            zin.trigger_len = ztr.len; zin.sni_off = ztr.sni_off; zin.sni_len = ztr.sni_len;
            zin.decoy_len = p.decoy_len;
            if (p.decoy_len && p.decoy) memcpy(zin.decoy, p.decoy, p.decoy_len);
            if (d2k_arm_plan_measured(&za, &zin, ztext, sizeof ztext) != 0) {
                fprintf(stderr, "%s: план не собрался\n", zc[k].name); failures++; continue;
            }
            for (int i = 0; i < 6 && zc[k].must[i]; i++) {
                if (!strstr(ztext, zc[k].must[i])) {
                    fprintf(stderr, "%s: в плане нет «%s»\n", zc[k].name, zc[k].must[i]);
                    failures++;
                }
            }
            if (zc[k].forbid && strstr(ztext, zc[k].forbid)) {
                fprintf(stderr, "%s: в плане лишнее «%s»\n", zc[k].name, zc[k].forbid);
                failures++;
            }
        }
    }
    /* Запись POISON длиной 13 (второй байт порчи: destopt) проходит текст →
       TLV → разбор → исполнение, и правка доходит до посылки; без minexec=23
       текст отвергается. (приёмы zapret/zapret2, 14.12.2026). */
    {
        d2k_trigger ztr = {0};
        ztr.len = 512; ztr.sni_off = 170; ztr.sni_len = 11;
        for (size_t j = 0; j < ztr.len; j++) { ztr.payload[j] = (uint8_t)(j * 13 + 3); }
        ztr.payload[0] = 0x16; ztr.payload[1] = 3; ztr.payload[2] = 1;
        ztr.payload[3] = (uint8_t)((ztr.len - 5) >> 8); ztr.payload[4] = (uint8_t)(ztr.len - 5);
        ztr.payload[5] = 1; ztr.payload[6] = 0;
        ztr.payload[7] = (uint8_t)((ztr.len - 9) >> 8); ztr.payload[8] = (uint8_t)(ztr.len - 9);
        static const char fmt[] =
            "d2k-plan 1 %u\nid 00000000000000000000000000000000\nproto tcp tls\n"
            "wire detect-tcp-v1\ninput tls-sni\nsegment 1400\n"
            "payload 1 0f0f0f0f\npoison 1 noack destopt\n"
            "fake payload=1 poison=1 repeats=1 gap_us=0 place=before\n"
            "split payload_start +1\norder forward\n";
        char zt[1024], zerr[200];
        uint8_t ztlv[D2K_PLAN_TLV_MAX], zout[256];
        size_t zn = 0;
        d2k_plan *zp = NULL;
        d2k_actions za = {0};
        d2k_pkt zpkt = {0};
        d2k_conn zc = {0};
        snprintf(zt, sizeof zt, fmt, 23u);
        if (d2k_plan_text_to_tlv(zt, ztlv, sizeof ztlv, &zn, zerr, sizeof zerr) != 0 ||
            d2k_plan_load(ztlv, zn, &zp, zerr, sizeof zerr) != 0) {
            fprintf(stderr, "noack/destopt: план не собрался: %s\n", zerr); failures++;
        } else {
            zpkt.seq = 10000; zpkt.payload = ztr.payload; zpkt.payload_len = ztr.len;
            zpkt.have_sni = 1; zpkt.sni_off = ztr.sni_off; zpkt.sni_len = ztr.sni_len;
            if (d2k_plan_apply(zp, NULL, &zpkt, &za) != 0 || za.n != 3) {
                fprintf(stderr, "noack/destopt: исполнение (%zu посылок, %s)\n",
                        za.n, za.refuse_why ? za.refuse_why : "-");
                failures++;
            } else {
                const d2k_emit *fe = &za.v[0];
                if (fe->kind != D2K_EMIT_FAKE ||
                    !(fe->poison & D2K_POISON_NOACK) || !(fe->poison2 & D2K_POISON2_DESTOPT)) {
                    fprintf(stderr, "noack/destopt: биты порчи не дошли до посылки\n");
                    failures++;
                }
                zc.family = 4; zc.ttl = 64; zc.window = 1000; zc.src_port = 1; zc.dst_port = 443;
                if (d2k_wire_build(&zc, fe, zout, sizeof zout) != 0) {
                    fprintf(stderr, "noack/destopt: на IPv4 с destopt выдан пакет\n");
                    failures++;
                }
                zc.family = 6;
                size_t wn = d2k_wire_build(&zc, fe, zout, sizeof zout);
                if (!wn || zout[6] != 60 || zout[40 + 8 + 13] != 0x08) {
                    fprintf(stderr, "noack/destopt: пакет IPv6 не по плану (n=%zu)\n", wn);
                    failures++;
                }
            }
            d2k_actions_free(&za);
            d2k_plan_free(zp);
        }
    }
    /* Ответы новых вопросов (14.12.2026) собираются d2k_compose_from_props в
       ту же посылку, что мерили: разрез +2, якорные разрезы, сдвиг seq,
       фальшивка без ACK / с заголовком IPv6 / с правкой формы. */
    {
        static const char *names[] = {
            "split-2", "frag-by-sni", "split-sni-mid", "tlsrec",
            "badseq-window", "fake-noack", "fake-hopbyhop", "fake-destopt",
            "fake-tlsmod-rnd", "fake-tlsmod-dupsid", NULL
        };
        prop_probe pq[PROP_QUESTIONS];
        int qn = prop_probes(pq, PROP_QUESTIONS);
        for (int i = 0; names[i]; i++) {
            int found = 0;
            for (int j = 0; j < qn; j++) {
                if (!strcmp(pq[j].p.name, names[i])) { found = 1; break; }
            }
            if (!found) {
                fprintf(stderr, "новый вопрос «%s» не найден в опросе\n", names[i]);
                failures++;
            }
        }
        d2k_dprops dpr = {0};
        d2k_poison outs[16];
        uint8_t ctl[64] = {0};
        for (size_t i = 0; i < sizeof ctl; i++) { ctl[i] = (uint8_t)(i * 5 + 1); }
        int n;
        dpr.split2_unblocks = D2K_TRI_TRUE;
        dpr.sni_start_unblocks = D2K_TRI_TRUE;
        dpr.sni_mid_unblocks = D2K_TRI_TRUE;
        dpr.accepts_badseq = D2K_TRI_TRUE;
        dpr.accepts_fake_noack = D2K_TRI_TRUE;
        dpr.accepts_fake_hopbyhop = D2K_TRI_TRUE;
        dpr.accepts_fake_destopt = D2K_TRI_TRUE;
        dpr.accepts_fake_tlsmod_rnd = D2K_TRI_TRUE;
        dpr.accepts_fake_tlsmod_dupsid = D2K_TRI_TRUE;
        dpr.tlsrec_unblocks = D2K_TRI_TRUE;
        n = d2k_compose_from_props(&dpr, ctl, sizeof ctl, outs, 16);
        int seen_split2 = 0, seen_sni_start = 0, seen_sni_mid = 0;
        int seen_badseq = 0, seen_noack = 0, seen_hbh = 0, seen_dst = 0;
        int seen_rnd = 0, seen_fresh = 0, seen_rec = 0;
        for (int i = 0; i < n; i++) {
            if (outs[i].split_pos == 2 && !outs[i].badsum) { seen_split2 = 1; }
            if (outs[i].split_sni_start && !outs[i].split_pos) { seen_sni_start = 1; }
            if (outs[i].split_sni_mid && !outs[i].split_pos) { seen_sni_mid = 1; }
            if (outs[i].seq_shift == -10000) { seen_badseq = 1; }
            if (outs[i].noack) { seen_noack = 1; }
            if (outs[i].hopbyhop) { seen_hbh = 1; }
            if (outs[i].destopt) { seen_dst = 1; }
            if (outs[i].tls_mod == 1u && outs[i].decoy_hello) { seen_rnd = 1; }
            if (outs[i].tls_mod == 2u && outs[i].decoy_hello) { seen_fresh = 1; }
            if (outs[i].record_boundary) { seen_rec = 1; }
        }
        if (!(seen_split2 && seen_sni_start && seen_sni_mid && seen_badseq &&
              seen_noack && seen_hbh && seen_dst && seen_rnd && seen_fresh && seen_rec)) {
            fprintf(stderr, "сборка из новых свойств потеряла приём (n=%d: %d%d%d%d%d%d%d%d%d%d)\n",
                    n, seen_split2, seen_sni_start, seen_sni_mid, seen_badseq,
                    seen_noack, seen_hbh, seen_dst, seen_rnd, seen_fresh, seen_rec);
            failures++;
        }
        /* Приём «границы TLS-записей» выражается отдельным планом
           record-boundary с разрезом в середине имени; плечо его отвергает. */
        {
            d2k_poison rp = {0};
            d2k_arm ra;
            char rwhy[160];
            rp.record_boundary = 1;
            if (d2k_arm_from_poison(&rp, &ra, rwhy, sizeof rwhy) == 0) {
                fprintf(stderr, "tlsrec: плечо приняло запись record-boundary\n");
                failures++;
            }
            const char *recplan =
                "d2k-plan 1 22\nid 00000000000000000000000000000000\n"
                "proto tcp tls\nrecord-boundary sni+5\norder forward\n";
            uint8_t rt[D2K_PLAN_TLV_MAX];
            size_t rtn = 0;
            char rerr[200];
            d2k_plan *R = NULL;
            if (d2k_plan_text_to_tlv(recplan, rt, sizeof rt, &rtn, rerr, sizeof rerr) != 0 ||
                d2k_plan_load(rt, rtn, &R, rerr, sizeof rerr) != 0) {
                fprintf(stderr, "tlsrec: план record-boundary не собрался: %s\n", rerr);
                failures++;
            } else {
                uint16_t off = 0;
                int st = d2k_plan_record_boundary_at(R, 170, 11, &off);
                if (st != 1 || off != 175) {
                    fprintf(stderr, "tlsrec: разрез record-boundary sni+5 дал %d/%u\n", st, (unsigned)off);
                    failures++;
                }
                d2k_plan_free(R);
            }
        }
    }
    /* tlsmod-вопросы: настоящее приветствие TLS 1.3 распознаётся как 1.3
       (иначе правка формы фальшивки отказывает), план с tlsmod=rnd/dupsid
       собирается и применяется к настоящему ClientHello. */
    {
        d2k_trigger real = {0};
        char terr[160];
        if (d2k_trigger_tls("example.com", 0, &real, terr, sizeof terr) != 0) {
            fprintf(stderr, "tlsmod: приветствие не собралось: %s\n", terr);
            failures++;
        } else {
            if (!d2k_raw_tls13_hello(real.payload, real.len)) {
                fprintf(stderr, "tlsmod: TLS 1.3 ClientHello не распознан\n");
                failures++;
            }
            /* Приём «границы TLS-записей»: приветствие режется на две записи
               в середине имени; вторая запись несёт верный заголовок длины. */
            {
                size_t cut = (size_t)real.sni_off + (size_t)real.sni_len / 2;
                uint8_t two[4096];
                size_t produced = 0;
                const char *why = NULL;
                if (real.sni_len <= 1 || real.sni_off <= 0 || cut < 9 || cut >= real.len ||
                    d2k_tls_record_boundary(real.payload, real.len, cut, two, sizeof two,
                                            &produced, &why) != 0 ||
                    produced != real.len + 5) {
                    fprintf(stderr, "tlsrec: приветствие не разложено на две записи (%s)\n",
                            why ? why : "длина");
                    failures++;
                } else if (two[0] != 0x16 || ((size_t)two[3] << 8 | two[4]) != cut - 5 ||
                           two[cut] != 0x16 ||
                           ((size_t)two[cut + 3] << 8 | two[cut + 4]) != real.len - cut) {
                    fprintf(stderr, "tlsrec: заголовки двух записей неверны\n");
                    failures++;
                }
            }
            prop_probe pq[PROP_QUESTIONS];
            int qn = prop_probes(pq, PROP_QUESTIONS);
            for (int qi = 0; qi < qn; qi++) {
                d2k_poison p = pq[qi].p;
                if (!p.tls_mod) { continue; }
                d2k_arm a;
                d2k_arm_input in = {0};
                char text[8192], err[200];
                uint8_t tlv[D2K_PLAN_TLV_MAX];
                size_t tn = 0;
                d2k_plan *plan = NULL;
                d2k_actions acts = {0};
                d2k_pkt pkt = {0};
                p.decoy = real.payload; p.decoy_len = real.len;
                in.trigger_len = real.len; in.sni_off = real.sni_off;
                in.sni_len = real.sni_len;
                in.decoy_len = p.decoy_len;
                memcpy(in.decoy, p.decoy, p.decoy_len);
                if (d2k_arm_from_poison(&p, &a, err, sizeof err) != 0 ||
                    d2k_arm_plan_measured(&a, &in, text, sizeof text) != 0 ||
                    d2k_plan_text_to_tlv(text, tlv, sizeof tlv, &tn, err, sizeof err) != 0 ||
                    d2k_plan_load(tlv, tn, &plan, err, sizeof err) != 0) {
                    fprintf(stderr, "tlsmod %s: план не собрался: %s\n", p.name, err);
                    failures++;
                    continue;
                }
                pkt.seq = 10000; pkt.payload = real.payload; pkt.payload_len = real.len;
                pkt.have_sni = 1; pkt.sni_off = real.sni_off; pkt.sni_len = real.sni_len;
                pkt.is_tls13 = 1;
                if (d2k_plan_apply(plan, NULL, &pkt, &acts) != 0) {
                    fprintf(stderr, "tlsmod %s: применение отказано: %s\n", p.name,
                            acts.refuse_why ? acts.refuse_why : "-");
                    failures++;
                } else if (acts.n == 0 || acts.v[0].kind != D2K_EMIT_FAKE) {
                    fprintf(stderr, "tlsmod %s: первой посылки-фальшивки нет\n", p.name);
                    failures++;
                }
                d2k_actions_free(&acts);
                d2k_plan_free(plan);
            }
        }
    }
    /* КОГДА НУЖЕН СОСТАВНОЙ ПРИЁМ (15.12.2026): L7 разбирается, порча
       принята, чистый TCP-разрез не берёт — тогда рецепт fake+multisplit-1,
       mid+md5x6 идёт первым; если чистый разрез уже берёт, составной не
       подмешивается. */
    {
        d2k_dprops cp;
        d2k_poison co[2];
        int cn;
        memset(&cp, 0, sizeof cp);
        cp.parses_l7 = D2K_TRI_TRUE;
        cp.validates_md5 = D2K_TRI_FALSE;
        cp.validates_checksum = D2K_TRI_FALSE;
        cp.split2_unblocks = D2K_TRI_FALSE;
        cp.sni_start_unblocks = D2K_TRI_FALSE;
        cp.sni_mid_unblocks = D2K_TRI_FALSE;
        cn = d2k_compose_composite_needed(&cp, co, 2);
        if (cn < 1 || !co[0].decoy_hello || !co[0].split_start1 ||
            !co[0].split_sni_mid || !co[0].md5 || co[0].repeats != 6) {
            fprintf(stderr, "составной по измеренной коробке не собран (%d)\n", cn);
            failures++;
        }
        d2k_dprops partial = cp;
        partial.validates_md5 = D2K_TRI_UNSET;
        cn = d2k_compose_composite_needed(&partial, co, 2);
        if (cn != 1 || co[0].md5 || !co[0].badsum) {
            fprintf(stderr,"unmeasured MD5 selected over observed checksum\n"); failures++;
        }
        partial.validates_checksum = D2K_TRI_UNSET;
        partial.tolerates_left_overlap = D2K_TRI_FALSE;
        if (d2k_compose_composite_needed(&partial, co, 2)) {
            fprintf(stderr,"overlap alone cannot establish a composite modifier\n"); failures++;
        }
        cp.accepts_badseq = D2K_TRI_TRUE;
        cp.accepts_fake_noack = D2K_TRI_TRUE;
        cp.accepts_fake_tlsmod_rnd = D2K_TRI_TRUE;
        cn = d2k_compose_composite_needed(&cp, co, 2);
        if (cn != 2 || !co[1].tls_mod || co[1].seq_shift != -10000 || !co[1].noack) {
            fprintf(stderr, "составной с принятыми осями не собран (%d)\n", cn);
            failures++;
        }
        cp.split2_unblocks = D2K_TRI_TRUE;
        if (d2k_compose_composite_needed(&cp, co, 2) != 0) {
            fprintf(stderr, "составной подмешан, когда чистый разрез уже проходит\n");
            failures++;
        }
    }
    /* Строка стратегии для журнала/совместимости доносит новые оси
       (15.12.2026): разрез, якоря, порча-отказ, tlsmod и record-boundary. */
    {
        struct { d2k_poison p; const char *need; const char *forbid; } sc[7];
        memset(sc, 0, sizeof sc);
        sc[0].p.split_pos = 2; sc[0].need = "pos=2";
        sc[1].p.split_sni_start = 1; sc[1].need = "pos=host"; sc[1].forbid = "midsld";
        sc[2].p.noack = 1; sc[2].need = "datanoack";
        sc[3].p.hopbyhop = 1; sc[3].need = "ip6_hopbyhop";
        sc[4].p.destopt = 1; sc[4].need = "ip6_destopt";
        sc[5].p.tls_mod = 1u; sc[5].p.decoy_hello = 1; sc[5].need = "tls_mod=rnd";
        sc[6].p.record_boundary = 1; sc[6].need = "record-boundary";
        for (int i = 0; i < 7; i++) {
            char sp[512];
            d2k_strategy_for_poison(&sc[i].p, sp, sizeof sp);
            if (!strstr(sp, sc[i].need) || !sp[0] ||
                (sc[i].forbid && strstr(sp, sc[i].forbid))) {
                fprintf(stderr, "строка стратегии %d не описывает приём: %s\n", i, sp);
                failures++;
            }
        }
        d2k_poison dp = {0};
        char sp[512];
        dp.tls_mod = 2u; dp.decoy_hello = 1; dp.md5 = 1; dp.split_start1 = 1; dp.split_sni_mid = 1;
        d2k_strategy_for_poison(&dp, sp, sizeof sp);
        if (!strstr(sp, "tls_mod=dupsid") || !strstr(sp, "pos=1,midsld")) {
            fprintf(stderr, "строка стратегии мультиразреза неверна: %s\n", sp);
            failures++;
        }
    }
    /* Поля новых вопросов пишутся по проходу, читаются как знание и
       переносятся обратно без потери (14.12.2026). */
    {
        d2k_dprops pd = {0};
        d2k_box_props kb = {0};
        d2k_poison z = {0};
        int8_t pv = D2K_PROP_UNKNOWN;
        apply_set(&pd, SET_SPLIT2, 1, &z);
        apply_set(&pd, SET_TLSREC, 1, &z);
        apply_set(&pd, SET_NOACK, 1, &z);
        apply_set(&pd, SET_TLSMOD_DUPSID, 1, &z);
        if (pd.split2_unblocks != D2K_TRI_TRUE || pd.tlsrec_unblocks != D2K_TRI_TRUE ||
            pd.accepts_fake_noack != D2K_TRI_TRUE ||
            pd.accepts_fake_tlsmod_dupsid != D2K_TRI_TRUE || pd.accepts_badseq != D2K_TRI_UNSET) {
            fprintf(stderr, "новые поля свойств записаны неверно\n");
            failures++;
        }
        kb.split2_unblocks = D2K_PROP_YES;
        kb.tlsrec_unblocks = D2K_PROP_NO;
        kb.accepts_fake_noack = D2K_PROP_YES;
        if (known_of(&kb, SET_SPLIT2, &pv) != D2K_PROP_YES || pv != D2K_PROP_YES ||
            known_of(&kb, SET_TLSREC, &pv) != D2K_PROP_NO || pv != D2K_PROP_YES ||
            known_of(&kb, SET_NOACK, &pv) != D2K_PROP_YES ||
            known_of(&kb, SET_BADSEQ, &pv) != D2K_PROP_UNKNOWN) {
            fprintf(stderr, "знание о новых свойствах читается неверно\n");
            failures++;
        }
        memset(&pd, 0, sizeof pd);
        known_into(&pd, SET_TLSMOD_DUPSID, D2K_PROP_NO);
        if (pd.accepts_fake_tlsmod_dupsid != D2K_TRI_FALSE) {
            fprintf(stderr, "знание о новом свойстве не перенесено в вектор\n");
            failures++;
        }
    }
    {
        static const char mfmt[] =
            "d2k-plan 1 22\nid 00000000000000000000000000000000\nproto tcp tls\n"
            "wire detect-tcp-v1\ninput tls-sni\nsegment 1400\n"
            "payload 1 0f0f0f0f\npoison 1 noack destopt\n"
            "fake payload=1 poison=1 repeats=1 gap_us=0 place=before\n"
            "split payload_start +1\norder forward\n";
        uint8_t mtlv[D2K_PLAN_TLV_MAX];
        size_t mn = 0;
        char merr[200];
        if (d2k_plan_text_to_tlv(mfmt, mtlv, sizeof mtlv, &mn, merr, sizeof merr) == 0) {
            fprintf(stderr, "noack/destopt: minexec=22 не отвергнут\n");
            failures++;
        }
    }
    prop_probe allq[PROP_QUESTIONS];
    int n_questions = prop_probes(allq, PROP_QUESTIONS);
    printf("probe-plan: %u inputs, %d catalog hypotheses, %d questions, %u skipped, %u mismatches\n",
           cases, np, n_questions, skipped, failures);
    return failures ? 1 : 0;
}
