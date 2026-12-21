/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

(function () {
  "use strict";
  const button = document.getElementById("diagnostic-download");
  const status = document.getElementById("diagnostic-status");
  if (!button || !status) return;
  button.addEventListener("click", async function () {
    if (button.disabled) return;
    button.disabled = true;
    status.textContent = "Получаем журналы…";
    try {
      const response = await fetch("/api/diagnostics?download", {
        method: "POST", headers: { "X-D2K-Panel": "1" }, cache: "no-store", redirect: "error"
      });
      if (!response.ok || !/^text\/plain\b/i.test(response.headers.get("Content-Type") || "")) {
        throw new Error("Unexpected log response");
      }
      const file = await response.blob();
      if (!file.size) throw new Error("Empty log response");
      const link = document.createElement("a");
      link.href = URL.createObjectURL(file);
      link.download = "d2k-logs.txt";
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(link.href), 30000);
      status.textContent = "Файл передан браузеру.";
    } catch {
      status.textContent = "Не удалось скачать журналы. Обновите страницу и попробуйте ещё раз.";
    } finally {
      button.disabled = false;
    }
  });
})();
