"""Yao 混淆电路：GC 生成（科研规范的参考实现）。

本文件严格对应图 3.1（GC generation）的步骤，强调可验证性与可读性，
不以性能或密码学强度为目标。
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from typing import Callable, Dict, List, Tuple


KEY_SIZE = 16  # 128-bit wire label key
LABEL_BYTES = KEY_SIZE + 1  # key bytes + 1 byte for point-and-permute bit


@dataclass(frozen=True)
class Label:
	"""线标签 (k, p)，其中 k 为密钥，p 为 point-and-permute 位。"""

	k: bytes
	p: int


@dataclass(frozen=True)
class Gate:
	"""二元逻辑门，func 为 (v_a, v_b) 的真值函数。"""

	gate_id: int
	in_a: int
	in_b: int
	out: int
	func: Callable[[int, int], int]


def _hash_gate(k_a: bytes, k_b: bytes, gate_id: int) -> bytes:
	"""H(k_a || k_b || i) -> LABEL_BYTES。

	注：为保证可复现性与简洁性，使用 SHA-256 作为 PRF 风格的哈希。
	"""

	gate_bytes = gate_id.to_bytes(4, "big", signed=False)
	digest = hashlib.sha256(k_a + k_b + gate_bytes).digest()
	return digest[:LABEL_BYTES]


def _label_to_bytes(label: Label) -> bytes:
	return label.k + bytes([label.p & 0x01])


def _bytes_to_label(buf: bytes) -> Label:
	return Label(k=buf[:KEY_SIZE], p=buf[KEY_SIZE] & 0x01)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
	return bytes(x ^ y for x, y in zip(a, b))


def generate_wire_labels(num_wires: int) -> Dict[int, Tuple[Label, Label]]:
	"""步骤 1：为每条导线 w_i 生成线标签。

	对每条导线随机选择两把密钥，并随机选取 0 标签的 p 位，
	然后令 p^1 = p^0 xor 1。
	"""

	labels: Dict[int, Tuple[Label, Label]] = {}
	for i in range(num_wires):
		k0 = os.urandom(KEY_SIZE)
		k1 = os.urandom(KEY_SIZE)
		p0 = int.from_bytes(os.urandom(1), "big") & 0x01
		p1 = p0 ^ 0x01
		labels[i] = (Label(k0, p0), Label(k1, p1))
	return labels


def garble_gate(gate: Gate, wire_labels: Dict[int, Tuple[Label, Label]]) -> List[bytes]:
	"""步骤 2(b)：构造 G_i 的混淆表（point-and-permute 排序）。

	对所有输入对 (v_a, v_b) ∈ {0,1}^2：
		e_{v_a,v_b} = H(k_a^{v_a} || k_b^{v_b} || i) xor w_c^{g(v_a,v_b)}。
	然后将条目放入位置 <p_a^{v_a}, p_b^{v_b}>。
	"""

	w_a0, w_a1 = wire_labels[gate.in_a]
	w_b0, w_b1 = wire_labels[gate.in_b]
	w_c0, w_c1 = wire_labels[gate.out]

	table = [b"" for _ in range(4)]
	for v_a in (0, 1):
		for v_b in (0, 1):
			w_a = w_a1 if v_a == 1 else w_a0
			w_b = w_b1 if v_b == 1 else w_b0
			v_c = gate.func(v_a, v_b)
			w_c = w_c1 if v_c == 1 else w_c0

			pad = _hash_gate(w_a.k, w_b.k, gate.gate_id)
			entry = _xor_bytes(pad, _label_to_bytes(w_c))

			idx = (w_a.p << 1) | w_b.p
			table[idx] = entry

	return table


def garble_circuit(
	num_wires: int, gates: List[Gate], output_wires: List[int]
) -> Tuple[Dict[int, Tuple[Label, Label]], List[List[bytes]], Dict[bytes, int]]:
	"""生成完整 GC 并附带输出解码表。"""

	wire_labels = generate_wire_labels(num_wires)
	garbled_tables = [garble_gate(g, wire_labels) for g in gates]

	# 输出解码表：label bytes -> 明文比特
	decoding: Dict[bytes, int] = {}
	for w in output_wires:
		w0, w1 = wire_labels[w]
		decoding[_label_to_bytes(w0)] = 0
		decoding[_label_to_bytes(w1)] = 1

	return wire_labels, garbled_tables, decoding


def example_build() -> None:
	"""示例：AND 电路 (w0 AND w1 -> w2)。"""

	gates = [Gate(gate_id=0, in_a=0, in_b=1, out=2, func=lambda a, b: a & b)]
	wire_labels, tables, decoding = garble_circuit(3, gates, [2])

	# 暴露数据结构以便检查（不产生 I/O 侧效应）。
	_ = (wire_labels, tables, decoding)


if __name__ == "__main__":
	example_build()

