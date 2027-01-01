#!/usr/bin/env python3
"""R28c: high-sensitivity LOW-CONCURRENCY multi-pass scan of the ~80 plausible Carbonio/Go candidate ports on 152.206.50.110.
Motivation: R28 v2 full scans at conc 400-500 missed known-open 80/443/465 (host drops SYN bursts / rate-limits per source),
so candidate ports need many low-concurrency passes. 10 passes x conc 6 x timeout 1.8s, shuffled each pass.
Then confirm + fingerprint any hit (reuses r28scan functions: TLS no-SNI/SNI, HTTP, LDAP bind/search, MySQL read-only)."""
import os, sys, json, time, random, asyncio, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import r28scan as R

CAND = sorted(set([
    25, 80, 110, 143, 443, 465, 587, 993, 995,
    389, 636, 3306, 5222, 5269, 5270, 5432, 6379,
    6070, 6071, 6072, 6073, 6074, 7021, 7022, 7023, 7024, 7025, 7026, 7027,
    7071, 7072, 7073, 7074, 7075, 7222, 7306, 7443,
    8080, 8081, 8088, 8090, 8188, 8443, 8735, 8742, 8743, 8744, 8800,
    9000, 9090, 10024, 10025, 10026, 10027, 10028, 11211, 27017, 33060,
    20000, 20001, 20002, 20003, 20004, 20005, 20006, 20007, 20008, 20009, 20010, 20011, 20012,
]))
S = {"start": R.ts(), "ip": R.IP, "mode": "r28c_lowconc", "cand_n": len(CAND), "cand": CAND}


async def _scan(ports, timeout, conc):
    openp, refused = [], []
    errors = {}
    sem = asyncio.Semaphore(conc)

    async def one(p):
        async with sem:
            await asyncio.sleep(random.uniform(0, 0.04))
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(R.IP, p), timeout)
                openp.append(p)
                try:
                    w.close()
                except Exception:
                    pass
            except asyncio.TimeoutError:
                pass
            except ConnectionRefusedError:
                refused.append(p)
            except OSError as e:
                errors[str(e)] = errors.get(str(e), 0) + 1

    await asyncio.gather(*[one(p) for p in ports])
    return sorted(set(openp)), sorted(set(refused)), errors


def gate():
    for i in range(6):
        r = {p: R.tcp_once(p, 4.0) for p in (25, 443, 80, 465)}
        R.log("  gate", r, flush=True)
        if any(v is not None for v in r.values()):
            return r
        time.sleep(5)
    return None


def main():
    S["egress"] = {}
    try:
        import urllib.request
        for u in ("https://api.ipify.org", "https://checkip.amazonaws.com"):
            try:
                S["egress"][u] = urllib.request.urlopen(u, timeout=10).read().decode().strip()
            except Exception as e:
                S["egress"][u] = repr(e)
    except Exception as e:
        S["egress"]["err"] = repr(e)
    R.log("EGRESS", S["egress"], flush=True)
    R.save("summary.json", S)
    g = gate()
    S["alive_pre"] = g
    R.save("summary.json", S)
    if not g:
        S["no_egress"] = True
        S["end"] = R.ts()
        R.save("summary.json", S)
        R.log("== NO_EGRESS DONE", flush=True)
        return
    votes = {}
    passes = []
    for i in range(10):
        pl = list(CAND)
        random.shuffle(pl)
        t0 = time.time()
        openp, refused, errors = asyncio.run(_scan(pl, 1.8, 6))
        el = round(time.time() - t0, 1)
        for p in openp:
            votes[p] = votes.get(p, 0) + 1
        passes.append({"pass": i, "open": openp, "refused": refused, "errors": errors, "elapsed": el, "ts": R.ts()})
        R.log("[lowconc%d] open=%s refused=%d el=%s" % (i, openp, len(refused), el), flush=True)
        R.save("passes_lowconc.json", passes)
    S["votes"] = votes
    cands = sorted(votes.keys())
    S["candidates"] = cands
    S["alive_mid"] = {p: R.tcp_once(p, 4.0) for p in (25, 443, 80, 465)}
    R.save("scan_votes.json", {"votes": votes, "candidates": cands, "passes": len(passes)})
    R.save("summary.json", S)
    R.log("CANDIDATES", cands, "votes", votes, "ALIVE_MID", S["alive_mid"], flush=True)
    # confirm
    confirm = {}
    for p in cands:
        vl = []
        for i in range(5):
            vl.append(R.tcp_once(p, 3.0))
            time.sleep(0.2)
        confirm[p] = {"ok": sum(1 for x in vl if x is not None), "times": vl}
    R.save("confirm.json", confirm)
    # fingerprint
    fps = {}
    for p in cands:
        if confirm[p]["ok"] >= 1:
            try:
                fp = R.fingerprint(p)
            except Exception as e:
                fp = {"port": p, "fatal": repr(e), "tb": traceback.format_exc()[:800]}
            fps[str(p)] = fp
            R.save("fingerprint_%d.json" % p, fp)
    R.save("fingerprints.json", fps)
    S["alive_post"] = {p: R.tcp_once(p, 4.0) for p in (25, 443, 80)}
    S["end"] = R.ts()
    R.save("summary.json", S)
    R.log("== DONE", S["end"], "CANDIDATES=", cands, flush=True)


if __name__ == "__main__":
    main()
