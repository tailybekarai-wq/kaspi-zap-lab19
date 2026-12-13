# -*- coding: utf-8 -*-
"""Қауіпсіздік қақпасы (security gate): ZAP есебін (traditional-json) оқып, саясатпен салыстырады.
Саясат: Жоғары (High) тәуекел = 0 болуы міндетті; Орташа (Medium) — ескерту ретінде көрсетіледі.
Нәтиже: терминалға кесте, GitHub Job Summary (markdown), ::error / ::warning аннотациялары, gate.json, exit code."""
import json
import os
import sys

RISK = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}
KK = {"High": "Жоғары", "Medium": "Орташа", "Low": "Төмен", "Informational": "Ақпарат"}
MAX = {"High": int(os.environ.get("MAX_HIGH", "0")), "Medium": int(os.environ.get("MAX_MEDIUM", "-1"))}   # -1 = шектеусіз


def main(path, out_dir="."):
    rep = json.load(open(path, encoding="utf-8"))
    alerts = []
    for site in rep.get("site", []):
        for a in site.get("alerts", []):
            r = RISK.get(str(a.get("riskcode")), "Informational")
            inst = a.get("instances") or [{}]
            alerts.append({"risk": r, "name": a["name"], "count": int(a.get("count", len(inst))), "cwe": a.get("cweid"),
                           "uri": inst[0].get("uri", ""), "param": inst[0].get("param", ""), "pluginid": a.get("pluginid")})
    by = {r: sum(1 for a in alerts if a["risk"] == r) for r in RISK.values()}
    fails = [r for r, m in MAX.items() if m >= 0 and by[r] > m]
    ok = not fails
    ver = os.environ.get("APP_VERSION", "?")
    print(f"ZAP нәтижесі ({ver}): " + ", ".join(f"{KK[r]} {by[r]}" for r in RISK.values()))
    for a in alerts:
        if a["risk"] in ("High", "Medium"):
            lvl = "error" if a["risk"] == "High" else "warning"
            print(f"::{lvl} title=ZAP {a['risk']}: {a['name']}::{a['uri']} param={a['param']} (CWE-{a['cwe']}, саны {a['count']})")
    print(("ҚАҚПА ӨТТІ" if ok else "ҚАҚПА ЖАБЫҚ — " + ", ".join(f"{KK[r]} > {MAX[r]}" for r in fails)))
    summ = os.environ.get("GITHUB_STEP_SUMMARY")
    md = [f"## OWASP ZAP — Kaspi Demo Secure ({ver})", "",
          f"**Қауіпсіздік қақпасы:** {'✅ өтті' if ok else '❌ жабық (Жоғары тәуекел табылды)'}", "",
          "| Тәуекел | Саны (түр) | Шек |", "|---|---|---|"]
    md += [f"| {KK[r]} | {by[r]} | {MAX.get(r, -1) if MAX.get(r, -1) >= 0 else '—'} |" for r in RISK.values()]
    md += ["", "| Тәуекел | Ескерту | Саны | URL | Параметр |", "|---|---|---|---|---|"]
    md += [f"| {KK[a['risk']]} | {a['name']} | {a['count']} | {a['uri']} | {a['param']} |" for a in alerts if a["risk"] != "Informational"]
    if summ:
        open(summ, "a", encoding="utf-8").write("\n".join(md) + "\n")
    json.dump({"version": ver, "passed": ok, "by_risk": by, "alerts": alerts},
              open(os.path.join(out_dir, "gate.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    sys.exit(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(sys.argv[1]))))
