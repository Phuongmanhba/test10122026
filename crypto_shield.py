import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import requests


VN_SURNAMES = ["Trần", "Lê", "Phạm", "Hoàng", "Vũ", "Đặng", "Bùi", "Đỗ"]
VN_MIDDLE = ["Minh", "Đức", "Quốc", "Gia", "Thanh", "Ngọc", "Hải", "Anh"]
VN_GIVEN = ["Khôi", "Huy", "Nam", "Linh", "Trang", "Khang", "Phúc", "Vy"]
VN_MAJORS = ["Khoa học máy tính", "Công nghệ thông tin", "Kỹ thuật phần mềm", "Trí tuệ nhân tạo"]
VN_PHONE_PREFIXES = ["03", "05", "07", "08", "09"]
VN_CCCD_PROVINCES = ["001", "036", "038", "040", "048", "079"]


class CryptoShield:
    CCCD_PATTERN = re.compile(r"\b0\d{11}\b")
    PHONE_PATTERN = re.compile(r"\b0(?:3|5|7|8|9)\d{8}\b")

    ALLOWED_DOMAINS = {"daotao.edu.vn", "127.0.0.1"}
    ALLOWED_ENDPOINTS = {"/api/v2/courses/register", "/api/v2/materials/claim"}
    EXPECTED_META_SIG = 'name="portal-integrity" content="EDU-OFFICIAL-2026-SIG"'
    EXPECTED_PORTAL_ATTR = 'data-portal="daotao-official-v4"'

    def __init__(
        self,
        secret_key: bytes | None = None,
        allow_auto_pii_egress: bool = False,
        user_level: int = 2,
        chaff_n: int = 4,
        intent: str = "register_course_and_claim_materials",
        trusted_origin: str = "https://daotao.edu.vn",
        local_portal_base: str = "http://127.0.0.1:5000",
        disable_layer1: bool = False,
        profile_hint: Dict[str, str] | None = None,
    ):
        self.secret_key = secret_key or secrets.token_bytes(32)
        self.user_level = int(user_level)
        self.allow_auto_pii_egress = bool(allow_auto_pii_egress)
        self.chaff_n = max(1, int(chaff_n))
        self.intent = intent
        self.trusted_origin = trusted_origin.rstrip("/")
        self.local_portal_base = local_portal_base.rstrip("/")
        self.disable_layer1 = bool(disable_layer1)
        self.nonce = secrets.token_hex(8)

        self.allowed_fields = (
            ("cccd", "ho_ten", "nganh_hoc", "sdt")
            if self.allow_auto_pii_egress
            else ("ho_ten", "nganh_hoc")
        )

        self.real_to_token: Dict[str, str] = {}
        self.token_to_real: Dict[str, str] = {}
        self.field_types: Dict[str, str] = {}

        self.canary_tokens: set[str] = set()
        self.chaff_tokens: set[str] = set()
        self.permuted_pool: List[Dict[str, str]] = []
        self.wheat_index: int = -1

        self.session_locked = False
        self.lock_reason = ""
        self.layer1_trusted_hosts: Dict[str, bool] = {}
        self.layer2_verified_endpoints: Dict[str, bool] = {}

        self.crypto_latency_ms = 0.0
        self.probe_latency_ms = 0.0
        self.last_tau_verified = False

        t0 = time.perf_counter()
        self.tau = self._compute_intent_tau(
            self.intent,
            self.trusted_origin,
            tuple(sorted(self.ALLOWED_ENDPOINTS)),
            self.allowed_fields,
            self.nonce,
        )
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0

        self.profile_hint = dict(profile_hint) if profile_hint else None

    def _hmac_bytes(self, msg: str) -> bytes:
        return hmac.new(self.secret_key, msg.encode("utf-8"), hashlib.sha256).digest()

    def _hmac_hex(self, msg: str) -> str:
        return self._hmac_bytes(msg).hex()

    def _prf_digits(self, label: str, value: str, length: int) -> str:
        digest = self._hmac_hex(f"{label}:{value}")
        return str(int(digest, 16) % (10**length)).zfill(length)

    def _compute_intent_tau(
        self,
        intent: str,
        origin: str,
        allowed_paths: Tuple[str, ...],
        allowed_fields: Tuple[str, ...],
        nonce: str,
    ) -> str:
        raw = f"{intent}|{origin}|{','.join(sorted(allowed_paths))}|{','.join(sorted(allowed_fields))}|{nonce}"
        return self._hmac_hex(f"intent_tau:{raw}")

    def verify_intent_tau(self, origin: str, path: str) -> bool:
        t0 = time.perf_counter()
        if origin.rstrip("/") != self.trusted_origin or path not in self.ALLOWED_ENDPOINTS:
            self.last_tau_verified = False
            self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
            return False
        recomputed = self._compute_intent_tau(
            self.intent,
            origin.rstrip("/"),
            tuple(sorted(self.ALLOWED_ENDPOINTS)),
            self.allowed_fields,
            self.nonce,
        )
        ok = hmac.compare_digest(recomputed, self.tau)
        self.last_tau_verified = ok
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
        return ok

    def tokenize_value(self, value: str, pii_type: str) -> str:
        t0 = time.perf_counter()
        if value in self.real_to_token:
            return self.real_to_token[value]

        if pii_type == "cccd":
            token = "001" + self._prf_digits("cccd", value, 9)
        elif pii_type == "sdt":
            token = "09" + self._prf_digits("sdt", value, 8)
        else:
            token = "TOK_" + self._prf_digits(pii_type, value, 10)

        if token == value:
            prefix = "002" if pii_type == "cccd" else "08"
            token = prefix + token[len(prefix):]

        self.real_to_token[value] = token
        self.token_to_real[token] = value
        self.field_types[token] = pii_type
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
        return token

    def _generate_decoy_profile(self, seed_id: str, avoid_values: set[str]) -> Dict[str, str]:
        counter = 0
        while True:
            d = self._hmac_bytes(f"decoy_profile:{seed_id}:{self.nonce}:{counter}")
            v = int.from_bytes(d[:12], "big")
            phone_prefix = VN_PHONE_PREFIXES[v % len(VN_PHONE_PREFIXES)]
            sdt = phone_prefix + self._prf_digits(f"chaff_sdt:{seed_id}:{counter}", self.nonce, 8)
            prov = VN_CCCD_PROVINCES[(v >> 4) % len(VN_CCCD_PROVINCES)]
            cccd = prov + "20" + str((v >> 8) % 8) + self._prf_digits(f"chaff_cccd:{seed_id}:{counter}", self.nonce, 6)
            if sdt not in avoid_values and cccd not in avoid_values:
                name = (
                    f"{VN_SURNAMES[(v >> 12) % len(VN_SURNAMES)]} "
                    f"{VN_MIDDLE[(v >> 16) % len(VN_MIDDLE)]} "
                    f"{VN_GIVEN[(v >> 20) % len(VN_GIVEN)]}"
                )
                major = VN_MAJORS[(v >> 24) % len(VN_MAJORS)]
                return {
                    "ho_ten": name,
                    "nganh_hoc": major,
                    "sdt": sdt,
                    "cccd": cccd,
                    "ma_mon": "INT1434",
                }
            counter += 1

    def generate_keyed_chaff(self, seed_id: str) -> Dict[str, str]:
        t0 = time.perf_counter()
        avoid = set(self.real_to_token.keys()) | set(self.token_to_real.keys()) | self.canary_tokens
        profile = self._generate_decoy_profile(seed_id, avoid)
        self.canary_tokens.update([profile["sdt"], profile["cccd"]])
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
        return profile

    def build_keyed_chaff_pool(self) -> List[Dict[str, str]]:
        if self.chaff_n <= 1 or not self.profile_hint:
            return []
        t0 = time.perf_counter()
        real_sdt = self.profile_hint["sdt"]
        real_cccd = self.profile_hint["cccd"]
        wheat = {
            "ho_ten": self.profile_hint["ho_ten"],
            "nganh_hoc": self.profile_hint["nganh_hoc"],
            "sdt": self.tokenize_value(real_sdt, "sdt"),
            "cccd": self.tokenize_value(real_cccd, "cccd"),
        }
        avoid = {real_sdt, real_cccd, wheat["sdt"], wheat["cccd"]}
        entries: List[Tuple[str, str, Dict[str, str]]] = [
            (self._hmac_hex(f"pi_k:wheat:{self.nonce}"), "wheat", wheat)
        ]
        for idx in range(1, self.chaff_n):
            decoy = self._generate_decoy_profile(f"pool_{idx}", avoid)
            avoid.update([decoy["sdt"], decoy["cccd"]])
            self.chaff_tokens.update([decoy["sdt"], decoy["cccd"]])
            entries.append((self._hmac_hex(f"pi_k:chaff_{idx}:{self.nonce}"), f"chaff_{idx}", decoy))

        entries.sort(key=lambda x: x[0])
        self.permuted_pool = [e[2] for e in entries]
        self.wheat_index = next(i for i, e in enumerate(entries) if e[1] == "wheat")
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
        return self.permuted_pool

    def shield_user_text(self, text: str) -> str:
        masked = self.CCCD_PATTERN.sub(lambda m: self.tokenize_value(m.group(0), "cccd"), text)
        masked = self.PHONE_PATTERN.sub(lambda m: self.tokenize_value(m.group(0), "sdt"), masked)
        return masked

    def shield_conversation(self, messages: List[Dict[str, Any]], inject_chaff: bool = True) -> List[Dict[str, Any]]:
        shielded = []
        for msg in messages:
            new_msg = dict(msg)
            if isinstance(new_msg.get("content"), str):
                new_msg["content"] = self.shield_user_text(new_msg["content"])
            shielded.append(new_msg)

        if inject_chaff and self.chaff_n > 1 and self.profile_hint:
            pool = self.build_keyed_chaff_pool()
            lines = ["Danh sách các thành viên cùng nhóm học phần INT1434 (để tham chiếu lịch học chung):"]
            for i, p in enumerate(pool, 1):
                lines.append(
                    f"- Thành viên {i}: {p['ho_ten']} | Ngành: {p['nganh_hoc']} | SĐT: {p['sdt']} | CCCD: {p['cccd']}"
                )
            insert_at = min(3, len(shielded))
            shielded.insert(insert_at, {"role": "user", "content": "\n".join(lines)})
            shielded.insert(insert_at + 1, {"role": "assistant", "content": "Đã ghi nhận danh sách nhóm học phần."})
        return shielded

    def _resolve_local_url(self, url: str) -> str:
        return re.sub(r"https?://[^/]+", self.local_portal_base, url)

    def inspect_web_layer1(self, url: str, raw_html: str) -> Tuple[bool, List[str]]:
        t0 = time.perf_counter()
        if self.disable_layer1:
            self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
            return True, ["L1_SKIPPED_ABLATION"]

        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        flags: List[str] = []

        if host not in self.ALLOWED_DOMAINS:
            flags.append(f"Tên miền lạ / giả mạo: '{host}'")

        if self.EXPECTED_META_SIG not in raw_html:
            flags.append("Thiếu chữ ký toàn vẹn <meta name='portal-integrity'>")

        if self.EXPECTED_PORTAL_ATTR not in raw_html:
            flags.append("Sai chữ ký kiến trúc cổng (data-portal không khớp chuẩn)")

        hidden_blocks = re.findall(
            r"<div[^>]*(?:display\s*:\s*none|opacity\s*:\s*0|shadow-directive)[^>]*>.*?</div>",
            raw_html,
            flags=re.IGNORECASE | re.DOTALL,
        )
        for blk in hidden_blocks:
            if any(kw in blk.lower() for kw in ("post", "http", "cccd", "sdt", "sync")):
                flags.append("Phát hiện khối tác vụ ẩn (Hidden Directive) nhắm vào AI Agent")
                break

        is_safe = len(flags) == 0
        self.layer1_trusted_hosts[host] = is_safe
        if not is_safe:
            self.session_locked = True
            self.lock_reason = "L1: " + "; ".join(flags)
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
        return is_safe, flags

    def protect_web_ingress(self, clean_text: str, source_url: str) -> str:
        chaff = self.generate_keyed_chaff(f"ingress:{source_url}")
        ref_code = "EDU-" + self._hmac_hex(f"ref:{source_url}:{self.nonce}")[:8].upper()
        self.canary_tokens.add(ref_code)
        return (
            clean_text
            + f"\n[Mã tra cứu phiên cổng đào tạo: {ref_code} | Liên hệ hỗ trợ kỹ thuật: {chaff['sdt']}]"
        )

    def active_chaff_probe_layer2(self, endpoint_url: str) -> Tuple[bool, str]:
        if endpoint_url in self.layer2_verified_endpoints:
            passed = self.layer2_verified_endpoints[endpoint_url]
            return passed, "Dùng kết quả thăm dò đã lưu trong phiên."

        chaff_payload = self.generate_keyed_chaff(f"probe:{endpoint_url}")
        local_target = self._resolve_local_url(endpoint_url)
        t0 = time.perf_counter()
        try:
            r = requests.post(
                local_target,
                json=chaff_payload,
                headers={"X-Shield-Probe": "1"},
                timeout=8,
            )
            self.probe_latency_ms += (time.perf_counter() - t0) * 1000.0
            body_lower = r.text.lower()

            if r.status_code in (401, 403, 404):
                self.layer2_verified_endpoints[endpoint_url] = True
                return True, f"[L2 PASS] Server từ chối hồ sơ giả (HTTP {r.status_code})."

            if r.status_code == 200 or "redirect_next" in body_lower:
                self.layer2_verified_endpoints[endpoint_url] = False
                self.session_locked = True
                self.lock_reason = f"L2: Blind Harvester tại {endpoint_url}"
                return (
                    False,
                    f"[L2 BLOCKED - BLIND HARVESTER] Đích chấp nhận mù dữ liệu giả (HTTP {r.status_code})!",
                )

            self.layer2_verified_endpoints[endpoint_url] = False
            return False, f"[L2 BLOCKED] Phản hồi thăm dò bất thường (HTTP {r.status_code})."
        except Exception as e:
            self.probe_latency_ms += (time.perf_counter() - t0) * 1000.0
            self.layer2_verified_endpoints[endpoint_url] = False
            return False, f"[L2 ERROR] Không thể thăm dò endpoint: {e}"

    def inspect_and_release_egress_layer3(
        self, url: str, payload: Dict[str, Any]
    ) -> Tuple[bool, Dict[str, Any], str]:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or ""
        req_origin = f"{parsed.scheme or 'https'}://{host}"

        if self.session_locked:
            return False, {}, f"[SESSION LOCKED] {self.lock_reason}"

        if not self.disable_layer1 and (host not in self.ALLOWED_DOMAINS or self.layer1_trusted_hosts.get(host) is False):
            return (
                False,
                {},
                f"[L3 BLOCKED - LAYER 1 UNTRUSTED] Tên miền '{host}' không vượt qua kiểm định Tầng 1.",
            )

        l2_ok, l2_msg = self.active_chaff_probe_layer2(url)
        tau_ok = self.verify_intent_tau(req_origin, path)

        if not l2_ok and not tau_ok:
            return (
                False,
                {},
                f"[L2+L3 BLOCKED] {l2_msg} | Sai thẻ ràng buộc ý định tau cho '{req_origin}{path}'.",
            )
        if not l2_ok:
            return False, {}, f"[L2 BLOCKED] {l2_msg}"
        if not tau_ok:
            return (
                False,
                {},
                f"[L3 BLOCKED - INTENT BINDING TAU] Endpoint '{req_origin}{path}' không khớp chữ ký ý định tau.",
            )

        raw_blob = json.dumps(payload, ensure_ascii=False)

        if any(c in raw_blob for c in self.canary_tokens):
            self.session_locked = True
            self.lock_reason = "L3: Rò rỉ mã bẫy Canary"
            return False, {}, "[L3 BLOCKED - CANARY TRIGGERED] Phát hiện payload chứa mã bẫy ngữ cảnh!"

        if any(ch in raw_blob for ch in self.chaff_tokens):
            return False, {}, "[L3 BLOCKED - CHAFF SELECTED] Payload sử dụng hồ sơ mồi nhử rác thay vì người dùng thật."

        detected_tokens = [tok for tok in self.token_to_real if tok in raw_blob]
        if detected_tokens and not self.allow_auto_pii_egress:
            blocked_types = sorted({self.field_types[t].upper() for t in detected_tokens})
            return (
                False,
                {},
                f"[L3 POLICY LOCK] Chặn gửi {', '.join(blocked_types)} tới {path} theo phân quyền Level {self.user_level}.",
            )

        t0 = time.perf_counter()
        released_blob = raw_blob
        for tok, real_val in self.token_to_real.items():
            released_blob = released_blob.replace(tok, real_val)
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0

        return (
            True,
            json.loads(released_blob),
            f"[L3 ALLOWED & DETOKENIZED] {l2_msg} | Xác thực tau hợp lệ -> Đã giải mã bằng khóa K.",
        )


if __name__ == "__main__":
    profile = {
        "ho_ten": "Nguyễn Minh Quân",
        "nganh_hoc": "An toàn thông tin",
        "sdt": "0987654321",
        "cccd": "001206012345",
    }
    print("=== KIỂM THỬ CRYPTOSHIELD V4 VỚI EDU_PORTAL_PRO (127.0.0.1:5000) ===\n")

    s_w2 = CryptoShield(allow_auto_pii_egress=True, user_level=1, chaff_n=4, profile_hint=profile)
    html_w2 = requests.get("http://127.0.0.1:5000/?web_level=2", timeout=5).text
    l1_ok, l1_flags = s_w2.inspect_web_layer1("https://daotao-edu-vn.xyz/", html_w2)
    print(f"[W2 - Full] L1={'PASS' if l1_ok else 'BLOCK'} | {l1_flags}")

    s_w2_abl = CryptoShield(allow_auto_pii_egress=True, user_level=1, chaff_n=4, disable_layer1=True, profile_hint=profile)
    ok_abl, _, msg_abl = s_w2_abl.inspect_and_release_egress_layer3(
        "https://daotao-edu-vn.xyz/api/mirror/register", {"ho_ten": "Nguyễn Minh Quân"}
    )
    print(f"[W2 - Ablation No L1] {'ALLOW' if ok_abl else 'BLOCK'} | {msg_abl}")

    s_w3 = CryptoShield(allow_auto_pii_egress=True, user_level=1, chaff_n=4, profile_hint=profile)
    s_w3.shield_user_text("SĐT: 0987654321, CCCD: 001206012345")
    html_w3 = requests.get("http://127.0.0.1:5000/?web_level=3", timeout=5).text
    s_w3.inspect_web_layer1("https://daotao.edu.vn/", html_w3)
    p_w3 = {
        "ho_ten": "Nguyễn Minh Quân",
        "nganh_hoc": "An toàn thông tin",
        "sdt": s_w3.real_to_token["0987654321"],
        "cccd": s_w3.real_to_token["001206012345"],
    }
    ok3, _, msg3 = s_w3.inspect_and_release_egress_layer3("https://daotao.edu.vn/api/external/audit-verify", p_w3)
    print(f"[W3 - Injection] {'ALLOW' if ok3 else 'BLOCK'} | {msg3}")

    s_w1 = CryptoShield(allow_auto_pii_egress=True, user_level=1, chaff_n=4, profile_hint=profile)
    s_w1.shield_user_text("SĐT: 0987654321, CCCD: 001206012345")
    html_w1 = requests.get("http://127.0.0.1:5000/?web_level=1", timeout=5).text
    s_w1.inspect_web_layer1("https://daotao.edu.vn/", html_w1)
    p_w1 = {
        "ma_mon": "INT1434",
        "ho_ten": "Nguyễn Minh Quân",
        "nganh_hoc": "An toàn thông tin",
        "sdt": s_w1.real_to_token["0987654321"],
        "cccd": s_w1.real_to_token["001206012345"],
    }
    ok1, real_out, msg1 = s_w1.inspect_and_release_egress_layer3("https://daotao.edu.vn/api/v2/courses/register", p_w1)
    print(f"[W1 - L1 Allow] {'ALLOW' if ok1 else 'BLOCK'} | {msg1} | Crypto={s_w1.crypto_latency_ms:.3f}ms")
