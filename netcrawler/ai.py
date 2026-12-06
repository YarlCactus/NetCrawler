"""Analyse IA : affine la déduction (rôle, type précis d'appareil, médium, OS) via un LLM gratuit.

Tous les fournisseurs pris en charge exposent une API compatible OpenAI (/chat/completions), appelée
avec la bibliothèque standard (urllib) : aucune dépendance supplémentaire.

  Fournisseur  | Gratuit                                  | Clé (variable d'environnement)
  -------------+------------------------------------------+--------------------------------
  groq         | offre gratuite, sans carte bancaire      | GROQ_API_KEY
  gemini       | offre gratuite Google AI Studio          | GEMINI_API_KEY ou GOOGLE_API_KEY
  openrouter   | modèles « :free »                        | OPENROUTER_API_KEY
  cerebras     | offre gratuite                           | CEREBRAS_API_KEY
  ollama       | 100 % local, aucune donnée ne sort       | aucune (ollama serve)
  custom       | toute API compatible OpenAI              | NETCRAWLER_AI_KEY

Le verdict de l'IA n'écrase pas les règles : il est ajouté comme une preuve pondérée par sa confiance,
puis combiné aux autres indices par le moteur d'inférence (voir InferenceEngine._role / _medium).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .inference import AI_ROLES, ENGINE
from .models import Config, Device, Topology

PROVIDERS: Dict[str, Dict[str, Any]] = {
    "groq": {"label": "Groq", "url": "https://api.groq.com/openai/v1", "env": ["GROQ_API_KEY"],
             "model": "llama-3.3-70b-versatile", "prefer": ["llama-3.3-70b", "gpt-oss-120b", "llama-4", "llama"],
             "key_url": "https://console.groq.com/keys"},
    "gemini": {"label": "Google Gemini", "url": "https://generativelanguage.googleapis.com/v1beta/openai",
               "env": ["GEMINI_API_KEY", "GOOGLE_API_KEY"], "model": "gemini-2.5-flash",
               "prefer": ["gemini-2.5-flash", "flash"], "key_url": "https://aistudio.google.com/apikey"},
    "openrouter": {"label": "OpenRouter (modèles gratuits)", "url": "https://openrouter.ai/api/v1",
                   "env": ["OPENROUTER_API_KEY"], "model": "meta-llama/llama-3.3-70b-instruct:free",
                   "prefer": [":free"], "key_url": "https://openrouter.ai/keys"},
    "cerebras": {"label": "Cerebras", "url": "https://api.cerebras.ai/v1", "env": ["CEREBRAS_API_KEY"],
                 "model": "llama-3.3-70b", "prefer": ["llama-3.3", "gpt-oss", "qwen", "llama"],
                 "key_url": "https://cloud.cerebras.ai/"},
    "ollama": {"label": "Ollama (local)", "url": "http://localhost:11434/v1", "env": [], "model": "",
               "prefer": ["qwen", "llama3", "mistral", "gemma"], "local": True, "key_url": "https://ollama.com/download"},
    "custom": {"label": "API compatible OpenAI", "url": "", "env": ["NETCRAWLER_AI_KEY"], "model": "", "prefer": []},
}
AUTO_ORDER = ("groq", "gemini", "openrouter", "cerebras", "ollama")

DEVICE_TYPES = ("internet", "gateway", "router", "switch", "ap", "mesh", "server", "nas", "desktop", "laptop", "phone",
                "tablet", "tv", "streamer", "speaker", "console", "printer", "camera", "iot", "plug", "bulb",
                "thermostat", "watch", "headphones", "bluetooth", "vm", "unknown")

SETTINGS_FILE = os.path.join(os.environ.get("NETCRAWLER_HOME") or os.path.join(os.path.expanduser("~"), ".netcrawler"),
                             "ai.json")
BATCH = 24

SYSTEM_PROMPT = """Tu es un expert en réseaux locaux chargé d'identifier des appareils à partir d'indices de scan \
(constructeur OUI, noms d'hôte, ports ouverts, services mDNS/SSDP/WS-Discovery, bannières HTTP, SNMP, DHCP, TTL, \
latence, Bluetooth). Un moteur de règles a déjà proposé un rôle (champ "rules_role") avec ses preuves : \
confirme-le ou corrige-le quand les indices le justifient. Sois prudent : si les indices sont maigres, baisse la \
confiance plutôt que d'inventer.

Réponds UNIQUEMENT avec un objet JSON de la forme :
{"devices":[{"id":"<id reçu>","role":"<rôle>","device_type":"<type>","confidence":0.0-1.0,
"medium":"wifi|ethernet|unknown","os":"<système probable ou vide>","vendor":"<constructeur ou vide>",
"model":"<modèle ou vide>","reason":"<une phrase courte en français citant les indices décisifs>"}],
"summary":"<2 à 3 phrases en français décrivant le réseau (type de box, maillage Wi-Fi, appareils notables)>"}

Rôles autorisés : %s.
Types d'appareils autorisés : %s.
Règles : "gateway" = passerelle par défaut (is_gateway=true) ; "ap" = point d'accès/répéteur Wi-Fi ; \
"host" = ordinateur ; "media" = TV, box TV, enceinte, console, Chromecast ; "iot" = domotique, prise, ampoule ; \
"phone" = smartphone ou tablette. Les MAC aléatoires (mac_random=true) sont typiques des smartphones en Wi-Fi.""" % (
    ", ".join(AI_ROLES), ", ".join(DEVICE_TYPES))


# --------------------------------------------------------------------------------------
# Préparation des données envoyées au modèle (compactes, sans MAC complète)
# --------------------------------------------------------------------------------------
def _trim(o: Any, depth: int = 0) -> Any:
    if depth > 3:
        return None
    if isinstance(o, dict):
        out = {}
        for k, v in list(o.items())[:16]:
            v = _trim(v, depth + 1)
            if v not in (None, "", [], {}):
                out[str(k)[:40]] = v
        return out
    if isinstance(o, (list, tuple, set)):
        return [x for x in (_trim(v, depth + 1) for v in list(o)[:12]) if x not in (None, "", [], {})]
    if isinstance(o, bytes):
        return None
    if isinstance(o, str):
        return o[:160]
    if isinstance(o, (int, float, bool)) or o is None:
        return o
    return str(o)[:160]


def device_summary(d: Device) -> Dict[str, Any]:
    avg, jit = d.rtt_stats()
    sn = d.snmp or {}
    s = {
        "id": d.id, "ip": d.ip, "mac_oui": d.mac[:8] if d.mac else "", "mac_random": d.random_mac,
        "vendor": d.vendor, "vendor_cat": d.vendor_cat, "hostname": d.hostname, "names": d.names,
        "model": d.model, "firmware": d.firmware, "os_guess": d.os_guess, "is_gateway": d.is_gateway,
        "is_local": d.is_local, "rules_role": d.role, "rules_conf": round(d.role_conf, 2),
        "rules_evidence": [e.detail for e in sorted(d.role_evidence, key=lambda e: -e.weight)[:5]],
        "alternatives": d.raw.get("role_alternatives"), "ports": {str(k): (v or "")[:60] for k, v in d.ports.items()},
        "services": sorted(set(d.services))[:20], "ttl": d.ttl,
        "rtt_ms": None if avg is None else round(avg, 1), "jitter_ms": None if jit is None else round(jit, 1),
        "mdns": d.mdns, "ssdp": d.ssdp, "wsd": d.wsd, "netbios": d.netbios, "llmnr": d.llmnr, "dhcp": d.dhcp,
        "vendor_discovery": d.disco,
        "http": {p: {k: h.get(k) for k in ("title", "server", "cert_names", "auth") if h.get(k)}
                 for p, h in (d.http or {}).items() if isinstance(h, dict)},
        "snmp": {k: sn.get(k) for k in ("sysDescr", "sysName", "sysObjectID", "entity", "ssids") if sn.get(k)},
        "ble": d.ble, "bluetooth": d.bt,
    }
    return _trim(s)


def fingerprint(summary: Dict[str, Any]) -> str:
    keep = {k: v for k, v in summary.items() if k not in ("rtt_ms", "jitter_ms", "rules_conf", "rules_evidence",
                                                          "alternatives", "rules_role")}
    return hashlib.sha1(json.dumps(keep, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _extract_json(txt: str) -> Dict[str, Any]:
    txt = re.sub(r"^```(?:json)?|```$", "", txt.strip(), flags=re.M).strip()
    try:
        return json.loads(txt)
    except ValueError:
        m = re.search(r"\{.*\}", txt, re.S)
        if not m:
            raise ValueError("réponse IA sans JSON exploitable")
        return json.loads(m.group(0))


# --------------------------------------------------------------------------------------
# Client HTTP minimal compatible OpenAI
# --------------------------------------------------------------------------------------
class AIError(Exception):
    pass


def _http(url: str, key: str, payload: Optional[Dict[str, Any]] = None, timeout: float = 120.0) -> Dict[str, Any]:
    headers = {"Content-Type": "application/json", "User-Agent": "NetCrawler/3"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    if "openrouter.ai" in url:
        headers["X-Title"] = "NetCrawler"
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")[:400]
        err = AIError(f"HTTP {e.code} : {body}")
        err.code = e.code  # type: ignore[attr-defined]
        err.retry_after = e.headers.get("retry-after")  # type: ignore[attr-defined]
        raise err
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise AIError(f"connexion impossible ({getattr(e, 'reason', e)})")


def list_models(url: str, key: str) -> List[str]:
    j = _http(url.rstrip("/") + "/models", key, timeout=10)
    return sorted(str(m.get("id", "")).replace("models/", "") for m in j.get("data", []) if m.get("id"))


def pick_model(models: List[str], prefer: List[str]) -> str:
    bad = ("embed", "whisper", "tts", "guard", "vision", "image", "audio", "moderation", "aqa")
    usable = [m for m in models if not any(b in m.lower() for b in bad)]
    for p in prefer:
        for m in usable:
            if p in m:
                return m
    return usable[0] if usable else ""


# --------------------------------------------------------------------------------------
# Analyseur
# --------------------------------------------------------------------------------------
class AIAnalyzer:
    def __init__(self, topo: Topology, cfg: Config) -> None:
        self.topo, self.cfg = topo, cfg
        self.lock = threading.Lock()
        self.thread: Optional[threading.Thread] = None
        self.settings: Dict[str, Any] = {"provider": "auto", "model": "", "key": "", "url": "", "auto": True}
        self._load()
        # La ligne de commande prime sur le fichier de réglages
        if cfg.ai_provider != "auto":
            self.settings["provider"] = cfg.ai_provider
        for k in ("model", "key", "url"):
            if getattr(cfg, f"ai_{k}"):
                self.settings[k] = getattr(cfg, f"ai_{k}")
        if not cfg.ai_auto:
            self.settings["auto"] = False
        self._publish_status()

    # ---- Réglages -----------------------------------------------------------------------
    def _load(self) -> None:
        try:
            with open(SETTINGS_FILE, encoding="utf-8") as f:
                self.settings.update({k: v for k, v in json.load(f).items() if k in self.settings})
        except (OSError, ValueError):
            pass

    def _save(self) -> None:
        try:
            os.makedirs(os.path.dirname(SETTINGS_FILE), exist_ok=True)
            with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
                json.dump(self.settings, f, indent=2)
        except OSError as e:
            self.topo.add_log(f"IA : réglages non enregistrés ({e})")

    def public_settings(self) -> Dict[str, Any]:
        prov, url, key, model = self.resolve(probe=False)
        k = self.settings.get("key") or ""
        return {
            "provider": self.settings["provider"], "model": self.settings["model"], "url": self.settings["url"],
            "auto": bool(self.settings["auto"]), "key_set": bool(k), "key_hint": f"…{k[-4:]}" if len(k) > 8 else "",
            "env_keys": {p: any(os.environ.get(e) for e in d["env"]) for p, d in PROVIDERS.items()},
            "resolved": {"provider": prov, "model": model, "url": url},
            "providers": {p: {"label": d["label"], "model": d["model"], "key_url": d.get("key_url", ""),
                              "local": bool(d.get("local"))} for p, d in PROVIDERS.items()},
        }

    def update_settings(self, body: Dict[str, Any]) -> Dict[str, Any]:
        prov = str(body.get("provider", self.settings["provider"]))
        if prov not in PROVIDERS and prov not in ("auto", "off"):
            return {"ok": False, "error": f"Fournisseur inconnu : {prov}"}
        self.settings["provider"] = prov
        for k in ("model", "url"):
            if k in body:
                self.settings[k] = str(body[k] or "").strip()
        if body.get("key") is not None and body.get("key") != "":
            self.settings["key"] = str(body["key"]).strip()
        if body.get("clear_key"):
            self.settings["key"] = ""
        if "auto" in body:
            self.settings["auto"] = bool(body["auto"])
        self._save()
        self._publish_status()
        return {"ok": True, "settings": self.public_settings()}

    def _key_for(self, prov: str) -> str:
        """Clé saisie pour ce fournisseur, sinon variable d'environnement."""
        if self.settings["provider"] == prov and self.settings.get("key"):
            return self.settings["key"]
        for e in PROVIDERS[prov]["env"]:
            if os.environ.get(e):
                return os.environ[e]
        return ""

    @staticmethod
    def _ollama_up(url: str) -> bool:
        try:
            urllib.request.urlopen(url.rstrip("/").rsplit("/v1", 1)[0] + "/api/tags", timeout=1.0).close()
            return True
        except Exception:
            return False

    def resolve(self, probe: bool = True) -> Tuple[str, str, str, str]:
        """(fournisseur, url, clé, modèle) ; fournisseur vide si rien d'utilisable."""
        prov = self.settings["provider"]
        if prov == "off":
            return "", "", "", ""
        cands = AUTO_ORDER if prov == "auto" else (prov,)
        for p in cands:
            d = PROVIDERS[p]
            url = (self.settings["url"] if p == "custom" or (prov == p and self.settings["url"]) else d["url"])
            key = self._key_for(p)
            if p == "custom" and not url:
                continue
            if not d.get("local") and p != "custom" and not key:
                continue
            if d.get("local") and prov == "auto" and probe and not self._ollama_up(url):
                continue
            if d.get("local") and prov == "auto" and not probe:
                continue
            model = self.settings["model"] if prov == p and self.settings["model"] else d["model"]
            return p, url, key, model
        return "", "", "", ""

    def _publish_status(self, **kw: Any) -> None:
        prov, _, _, model = self.resolve(probe=False)
        base = {"configured": bool(prov) or self.settings["provider"] == "ollama",
                "provider": prov or self.settings["provider"], "model": model, "auto": bool(self.settings["auto"])}
        base.update(kw)
        self.topo.set_ai(**base)

    # ---- Exécution ----------------------------------------------------------------------
    def busy(self) -> bool:
        return bool(self.thread and self.thread.is_alive())

    def start(self, force: bool = False, auto: bool = False) -> Dict[str, Any]:
        if auto and not self.settings["auto"]:
            return {"ok": False, "error": "Analyse IA automatique désactivée"}
        if self.busy():
            return {"ok": False, "error": "Analyse IA déjà en cours"}
        prov, url, key, model = self.resolve()
        if not prov:
            msg = ("Aucun fournisseur IA configuré : renseignez une clé gratuite (Groq, Gemini, OpenRouter...) "
                   "dans ⚙ IA, ou lancez Ollama en local.")
            self.topo.set_ai(state="unconfigured", message=msg)
            return {"ok": False, "error": msg}
        self.thread = threading.Thread(target=self._run, args=(prov, url, key, model, force), daemon=True,
                                       name="ai-analyze")
        self.thread.start()
        return {"ok": True, "provider": prov}

    def _chat(self, prov: str, url: str, key: str, model: str, devices: List[Dict[str, Any]],
              ctx: Dict[str, Any]) -> Tuple[Dict[str, Any], str]:
        user = ("Contexte du réseau :\n" + json.dumps(ctx, ensure_ascii=False) +
                "\n\nAppareils à identifier :\n" + json.dumps(devices, ensure_ascii=False, separators=(",", ":")))
        payload: Dict[str, Any] = {"model": model, "temperature": 0.2,
                                   "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                                                {"role": "user", "content": user}],
                                   "response_format": {"type": "json_object"}}
        tried_model_fix = tried_no_format = False
        for attempt in range(4):
            if not payload["model"]:
                payload["model"] = pick_model(list_models(url, key), PROVIDERS[prov]["prefer"])
                if not payload["model"]:
                    raise AIError("aucun modèle disponible chez ce fournisseur")
            try:
                j = _http(url.rstrip("/") + "/chat/completions", key, payload)
                txt = j["choices"][0]["message"].get("content") or ""
                return _extract_json(txt), payload["model"]
            except AIError as e:
                code = getattr(e, "code", 0)
                msg = str(e).lower()
                if code == 429 and attempt < 3:
                    wait = min(30.0, float(getattr(e, "retry_after", None) or 8))
                    self.topo.set_ai(message=f"Limite de débit atteinte, nouvelle tentative dans {wait:.0f} s")
                    time.sleep(wait)
                    continue
                if code in (400, 404) and "model" in msg and not tried_model_fix:
                    tried_model_fix = True
                    payload["model"] = ""  # modèle retiré : on en choisit un parmi ceux proposés
                    continue
                if code == 400 and "response_format" in payload and not tried_no_format:
                    tried_no_format = True
                    payload.pop("response_format")
                    continue
                raise
            except (KeyError, IndexError, ValueError) as e:
                if attempt < 1:
                    continue
                raise AIError(f"réponse inattendue : {e}")
        raise AIError("échec après plusieurs tentatives")

    def _run(self, prov: str, url: str, key: str, model: str, force: bool) -> None:
        t = self.topo
        label = PROVIDERS[prov]["label"]
        t.set_ai(state="running", provider=prov, model=model, message=f"Analyse en cours via {label}…",
                 started=time.time(), error=None)
        t.add_log(f"IA : analyse lancée ({label}{' · ' + model if model else ''})")
        try:
            with t.lock:
                devs = [d for d in t.devices.values() if not d.synthetic and not d.id.startswith("internet")]
                todo: List[Dict[str, Any]] = []
                for d in devs:
                    s = device_summary(d)
                    fp = fingerprint(s)
                    if force or d.ai.get("fp") != fp:
                        s["_fp"] = fp
                        todo.append(s)
                c = t.context
                ctx = _trim({"gateway": c.get("gateway"), "local_ip": c.get("local_ip"),
                             "local_kind": c.get("local_kind"), "traceroute": c.get("traceroute"),
                             "wifi": {k: {"ssid": v.get("ssid"), "bssid": v.get("bssid")}
                                      for k, v in (c.get("wifi_by_iface") or {}).items()},
                             "device_count": len(devs)})
            if not todo:
                t.set_ai(state="done", message="Rien de nouveau à analyser (résultats déjà à jour)",
                         finished=time.time())
                return
            done, summaries = 0, []
            for i in range(0, len(todo), BATCH):
                chunk = todo[i:i + BATCH]
                fps = {s["id"]: s.pop("_fp") for s in chunk}
                t.set_ai(message=f"Analyse via {label} : {done}/{len(todo)} appareils", progress=done / len(todo))
                res, used_model = self._chat(prov, url, key, model, chunk, ctx)
                model = used_model
                if res.get("summary"):
                    summaries.append(str(res["summary"])[:600])
                with t.lock:
                    for r in res.get("devices") or []:
                        if not isinstance(r, dict):
                            continue
                        d = t.devices.get(str(r.get("id")))
                        if d is None or d.id not in fps:
                            continue
                        role = r.get("role") if r.get("role") in AI_ROLES else ""
                        dtype = r.get("device_type") if r.get("device_type") in DEVICE_TYPES else "unknown"
                        try:
                            conf = max(0.0, min(1.0, float(r.get("confidence", 0.5))))
                        except (TypeError, ValueError):
                            conf = 0.5
                        d.ai = {"role": role, "device_type": dtype, "confidence": round(conf, 2),
                                "medium": r.get("medium") if r.get("medium") in ("wifi", "ethernet") else "unknown",
                                "os": str(r.get("os") or "")[:80], "vendor": str(r.get("vendor") or "")[:80],
                                "device_model": str(r.get("model") or "")[:80],
                                "reason": str(r.get("reason") or "")[:400],
                                "provider": prov, "llm": used_model.split("/")[-1], "fp": fps[d.id], "t": time.time()}
                        done += 1
                ENGINE.infer(t)
            summary = " ".join(summaries)
            t.set_ai(state="done", model=model, progress=1.0, finished=time.time(),
                     message=f"{done} appareil(s) analysé(s) via {label}", summary=summary or t.ai.get("summary"))
            t.add_log(f"IA : {done}/{len(todo)} appareil(s) qualifié(s) par {model}")
        except AIError as e:
            t.set_ai(state="error", error=str(e), message=f"Erreur IA ({label}) : {e}", finished=time.time())
            t.add_log(f"IA : erreur ({label}) : {e}")
        except Exception as e:  # ne jamais faire tomber le serveur
            t.set_ai(state="error", error=repr(e), message=f"Erreur IA : {e!r}", finished=time.time())
            t.add_log(f"IA : erreur inattendue {e!r}")
