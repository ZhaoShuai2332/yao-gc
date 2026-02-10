"""Yao 混淆电路：协议执行（科研规范的参考实现）。

本文件严格对应图 3.2（protocol），并复用 yao-gc-generation.py 的 GC 生成。
"""

from __future__ import annotations

from typing import Dict, List, Tuple
import importlib.util
import pathlib

# 从带连字符的文件名加载生成模块。
_GEN_PATH = pathlib.Path(__file__).with_name("yao-gc-generation.py")
_spec = importlib.util.spec_from_file_location("yao_gc_generation", _GEN_PATH)
if _spec is None or _spec.loader is None:
	raise ImportError("Failed to locate yao-gc-generation.py")
_gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gen)

Gate = _gen.Gate
Label = _gen.Label
_bytes_to_label = _gen._bytes_to_label
_hash_gate = _gen._hash_gate
_label_to_bytes = _gen._label_to_bytes
_xor_bytes = _gen._xor_bytes
garble_circuit = _gen.garble_circuit


def select_active_label(labels: Tuple[Label, Label], bit: int) -> Label:
	"""步骤 2：P1 为自身输入位发送对应的 active label。"""

	return labels[1] if bit == 1 else labels[0]


def simulate_ot_sender_receiver(
	labels: Tuple[Label, Label], choice_bit: int
) -> Label:
	"""步骤 3：模拟 OT，使接收方仅获得其选择位对应的标签。

	注：此处为 OT 接口的功能占位实现。
	"""

	return labels[1] if choice_bit == 1 else labels[0]


def evaluate_garbled_gate(
	gate: Gate, table: List[bytes], w_a: Label, w_b: Label
) -> Label:
	"""步骤 4(a)：基于 point-and-permute 计算门的输出标签。"""

	idx = (w_a.p << 1) | w_b.p
	pad = _hash_gate(w_a.k, w_b.k, gate.gate_id)
	out_bytes = _xor_bytes(pad, table[idx])
	return _bytes_to_label(out_bytes)


def evaluate_circuit(
	gates: List[Gate], tables: List[List[bytes]], active_inputs: Dict[int, Label]
) -> Dict[int, Label]:
	"""按顺序评估全部混淆门，返回所有输出线的 active label。"""

	active: Dict[int, Label] = dict(active_inputs)
	for gate, table in zip(gates, tables):
		w_a = active[gate.in_a]
		w_b = active[gate.in_b]
		active[gate.out] = evaluate_garbled_gate(gate, table, w_a, w_b)
	return active


def decode_outputs(
	active: Dict[int, Label], output_wires: List[int], decoding: Dict[bytes, int]
) -> List[int]:
	"""步骤 5：使用输出解码表得到明文输出。"""

	return [decoding[_label_to_bytes(active[w])] for w in output_wires]


def example_protocol_run() -> None:
	"""端到端示例：P1 与 P2 对单个 AND 门进行协议执行。"""

	gates = [Gate(gate_id=0, in_a=0, in_b=1, out=2, func=lambda a, b: a & b)]
	output_wires = [2]

	# 步骤 1：P1 生成 GC 并发送给 P2。
	wire_labels, tables, decoding = garble_circuit(3, gates, output_wires)

	# 步骤 2：P1 发送自身输入（wire 0）的 active labels。
	x = 1
	active_inputs: Dict[int, Label] = {0: select_active_label(wire_labels[0], x)}

	# 步骤 3：对 P2 的输入线执行 OT（wire 1）。
	y = 0
	active_inputs[1] = simulate_ot_sender_receiver(wire_labels[1], y)

	# 步骤 4：P2 逐门评估混淆电路。
	active = evaluate_circuit(gates, tables, active_inputs)

	# 步骤 5：解码输出。
	outputs = decode_outputs(active, output_wires, decoding)

	_ = outputs  # 示例保持无 I/O 侧效应


if __name__ == "__main__":
	example_protocol_run()

