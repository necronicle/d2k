/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_http_compose.c — сборка HTTP-плана из измеренных свойств.
 *
 * Проверяет, что план СОБИРАЕТСЯ из подтверждённых свойств (а не берётся из
 * фиксированного списка), что якорь разреза — измеренный, и что каждый
 * собранный план принимается настоящим разборщиком d2k_plantlv.
 */
#include <stdio.h>
#include <string.h>

#include "http_props.h"
#include "http_compose.h"
#include "../core/include/d2k_plantlv.h"

static int fails;
#define CHECK(x) do { if (!(x)) { printf("compose:%d: %s\n", __LINE__, #x); fails++; } } while (0)

static int valid_plan(const char *text) {
    static uint8_t tlv[D2K_PLAN_TLV_MAX];
    size_t n = 0;
    char err[200];
    int rc = d2k_plan_text_to_tlv(text, tlv, sizeof tlv, &n, err, sizeof err);
    if (rc != 0) { printf("  план отвергнут разборщиком: %s\n", err); }
    return rc == 0 && n > 0;
}

int main(void) {
    uint8_t id[16];
    for (int i = 0; i < 16; i++) { id[i] = (uint8_t)(i + 1); }
    char plan[4096], why[256];
    d2k_http_props p;

    /* 1. Ничего не измерено — плана нет (уходим в резервный подбор). */
    d2k_http_props_init(&p);
    CHECK(d2k_http_compose_plan(&p, id, plan, sizeof plan, why, sizeof why) == 0);

    /* 2. H1, победил якорь sld_middle — план режет по ИЗМЕРЕННОМУ якорю,
       а не по жёсткому sni_middle фиксированной лестницы. */
    d2k_http_props_init(&p);
    p.host_single_segment = D2K_HTTP_PROP_YES;
    snprintf(p.winning_anchor, sizeof p.winning_anchor, "sld_middle");
    CHECK(d2k_http_compose_plan(&p, id, plan, sizeof plan, why, sizeof why) == 1);
    CHECK(strstr(plan, "split sld_middle +0") != NULL);
    CHECK(strstr(plan, "split sni_middle") == NULL);
    CHECK(strstr(why, "H1") != NULL);
    CHECK(valid_plan(plan));

    /* 3. H1 + H3 — разрез по Host и приманка с испорченной суммой. */
    d2k_http_props_init(&p);
    p.host_single_segment = D2K_HTTP_PROP_YES;
    p.no_checksum_check   = D2K_HTTP_PROP_YES;
    CHECK(d2k_http_compose_plan(&p, id, plan, sizeof plan, why, sizeof why) == 1);
    CHECK(strstr(plan, "poison 1 badsum") != NULL);
    CHECK(strstr(plan, "fake payload=1 poison=1") != NULL);
    CHECK(strstr(plan, "split sni_middle +0") != NULL);
    CHECK(valid_plan(plan));

    /* 4. Только H3 — целая приманка без разреза (как fake-badsum-whole). */
    d2k_http_props_init(&p);
    p.no_checksum_check = D2K_HTTP_PROP_YES;
    CHECK(d2k_http_compose_plan(&p, id, plan, sizeof plan, why, sizeof why) == 1);
    CHECK(strstr(plan, "poison 1 badsum") != NULL);
    CHECK(strstr(plan, "split ") == NULL);
    CHECK(valid_plan(plan));

    /* 5. Только H2 — разрез и обратный порядок с паузой. */
    d2k_http_props_init(&p);
    p.arrival_order = D2K_HTTP_PROP_YES;
    CHECK(d2k_http_compose_plan(&p, id, plan, sizeof plan, why, sizeof why) == 1);
    CHECK(strstr(plan, "split ") != NULL);
    CHECK(strstr(plan, "order reverse") != NULL);
    CHECK(strstr(plan, "pace 12000") != NULL);
    CHECK(valid_plan(plan));

    /* 6. Только H4 — приманка с номером вне окна. */
    d2k_http_props_init(&p);
    p.ignores_seq = D2K_HTTP_PROP_YES;
    CHECK(d2k_http_compose_plan(&p, id, plan, sizeof plan, why, sizeof why) == 1);
    CHECK(strstr(plan, "poison 1 seqshift=-66000") != NULL);
    CHECK(valid_plan(plan));

    /* 7. Недопустимый для HTTP якорь (record_end — только TLS) отвергается. */
    d2k_http_props_init(&p);
    p.host_single_segment = D2K_HTTP_PROP_YES;
    snprintf(p.winning_anchor, sizeof p.winning_anchor, "record_end");
    CHECK(d2k_http_compose_plan(&p, id, plan, sizeof plan, why, sizeof why) == -1);

    /* 8. Счётчик подтверждённых свойств. */
    d2k_http_props_init(&p);
    p.host_single_segment = D2K_HTTP_PROP_YES;
    p.no_checksum_check   = D2K_HTTP_PROP_YES;
    CHECK(d2k_http_props_yes_count(&p) == 2);
    CHECK(d2k_http_props_measured(&p) == 1);

    /* 9. H5 — происхождение: байты плана те же, но why говорит о защите
       каждого keep-alive подзапроса. */
    d2k_http_props_init(&p);
    p.host_single_segment = D2K_HTTP_PROP_YES;
    p.keepalive_reinspect = D2K_HTTP_PROP_YES;
    CHECK(d2k_http_compose_plan(&p, id, plan, sizeof plan, why, sizeof why) == 1);
    CHECK(strstr(why, "H5") != NULL);
    CHECK(valid_plan(plan));

    /* 10. Очередь свобод из модели свойств — композер как источник порядка.
       Пока H1 не подтверждён, очередь начинается с замера на середине имени
       (свободные формы зонда), затем — ещё не проверенные якоря и сочетания. */
    char keys[16][40];
    d2k_http_props_init(&p);
    size_t nk = d2k_http_compose_candidates(&p, keys, 16);
    CHECK(nk == 9 && !strcmp(keys[0], "split") && !strcmp(keys[1], "disorder") &&
          !strcmp(keys[2], "fake-badsum") && !strcmp(keys[3], "fake-seqshift") &&
          !strcmp(keys[4], "split:sld_middle") && !strcmp(keys[5], "disorder:sld_middle") &&
          !strcmp(keys[6], "split:hello_middle") && !strcmp(keys[7], "fake-badsum:sld_middle") &&
          !strcmp(keys[8], "fake-seqshift:sld_middle"));
    d2k_http_props_init(&p);
    p.host_single_segment = D2K_HTTP_PROP_YES;
    snprintf(p.winning_anchor, sizeof p.winning_anchor, "sld_middle");
    p.arrival_order = D2K_HTTP_PROP_YES;
    p.no_checksum_check = D2K_HTTP_PROP_YES;
    nk = d2k_http_compose_candidates(&p, keys, 8);
    CHECK(nk == 2 && !strcmp(keys[0], "disorder:sld_middle") &&
          !strcmp(keys[1], "fake-badsum:sld_middle"));
    d2k_http_props_init(&p);
    p.host_single_segment = D2K_HTTP_PROP_YES;
    snprintf(p.winning_anchor, sizeof p.winning_anchor, "hello_middle");
    p.ignores_seq = D2K_HTTP_PROP_YES;
    nk = d2k_http_compose_candidates(&p, keys, 8);
    CHECK(nk == 1 && !strcmp(keys[0], "fake-seqshift:hello_middle"));

    printf("HTTP compose: %d failures\n", fails);
    return fails ? 1 : 0;
}
