// Yao 混淆电路：协议执行（科研规范的参考实现）。
// 本文件严格对应图 3.2，并实现混淆电路的评估流程。

#include <array>
#include <cstdint>
#include <functional>
#include <random>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace gc {

constexpr std::size_t kKeySize = 16;
constexpr std::size_t kLabelBytes = 17;

struct Label {
	std::array<std::uint8_t, kKeySize> k;
	std::uint8_t p;
};

struct Gate {
	int gate_id;
	int in_a;
	int in_b;
	int out;
	std::function<int(int, int)> func;
};

std::array<std::uint8_t, kLabelBytes> HashGate(
	const std::array<std::uint8_t, kKeySize>& k_a,
	const std::array<std::uint8_t, kKeySize>& k_b,
	int gate_id) {
	std::uint64_t h = 1469598103934665603ULL;
	auto mix = [&h](std::uint8_t b) {
		h ^= static_cast<std::uint64_t>(b);
		h *= 1099511628211ULL;
	};
	for (auto b : k_a) mix(b);
	for (auto b : k_b) mix(b);
	for (int i = 0; i < 4; ++i) mix(static_cast<std::uint8_t>((gate_id >> (8 * i)) & 0xFF));

	std::array<std::uint8_t, kLabelBytes> out{};
	for (std::size_t i = 0; i < kLabelBytes; ++i) {
		h ^= h >> 12;
		h ^= h << 25;
		h ^= h >> 27;
		std::uint64_t z = h * 2685821657736338717ULL;
		out[i] = static_cast<std::uint8_t>(z & 0xFF);
	}
	return out;
}

std::array<std::uint8_t, kLabelBytes> LabelToBytes(const Label& label) {
	std::array<std::uint8_t, kLabelBytes> buf{};
	for (std::size_t i = 0; i < kKeySize; ++i) buf[i] = label.k[i];
	buf[kKeySize] = static_cast<std::uint8_t>(label.p & 0x01);
	return buf;
}

Label BytesToLabel(const std::array<std::uint8_t, kLabelBytes>& buf) {
	Label label{};
	for (std::size_t i = 0; i < kKeySize; ++i) label.k[i] = buf[i];
	label.p = static_cast<std::uint8_t>(buf[kKeySize] & 0x01);
	return label;
}

std::array<std::uint8_t, kLabelBytes> XorBytes(
	const std::array<std::uint8_t, kLabelBytes>& a,
	const std::array<std::uint8_t, kLabelBytes>& b) {
	std::array<std::uint8_t, kLabelBytes> out{};
	for (std::size_t i = 0; i < kLabelBytes; ++i) out[i] = a[i] ^ b[i];
	return out;
}

using WireLabels = std::unordered_map<int, std::pair<Label, Label>>;

struct GarbledCircuit {
	WireLabels wire_labels;
	std::vector<std::array<std::array<std::uint8_t, kLabelBytes>, 4>> tables;
	std::unordered_map<std::string, int> decoding;
};

WireLabels GenerateWireLabels(int num_wires) {
	// Step 1: random label generation with p^1 = p^0 xor 1.
	std::random_device rd;
	std::mt19937_64 gen(rd());
	std::uniform_int_distribution<int> bit_dist(0, 1);
	std::uniform_int_distribution<int> byte_dist(0, 255);

	WireLabels labels;
	for (int i = 0; i < num_wires; ++i) {
		Label w0{};
		Label w1{};
		for (std::size_t j = 0; j < kKeySize; ++j) {
			w0.k[j] = static_cast<std::uint8_t>(byte_dist(gen));
			w1.k[j] = static_cast<std::uint8_t>(byte_dist(gen));
		}
		w0.p = static_cast<std::uint8_t>(bit_dist(gen));
		w1.p = static_cast<std::uint8_t>(w0.p ^ 0x01);
		labels.emplace(i, std::make_pair(w0, w1));
	}
	return labels;
}

std::array<std::array<std::uint8_t, kLabelBytes>, 4> GarbleGate(
	const Gate& gate, const WireLabels& wire_labels) {
	// Step 2(b): build G_i table with point-and-permute ordering.
	const auto& w_a = wire_labels.at(gate.in_a);
	const auto& w_b = wire_labels.at(gate.in_b);
	const auto& w_c = wire_labels.at(gate.out);

	std::array<std::array<std::uint8_t, kLabelBytes>, 4> table{};
	for (int v_a = 0; v_a <= 1; ++v_a) {
		for (int v_b = 0; v_b <= 1; ++v_b) {
			const Label& la = (v_a == 1) ? w_a.second : w_a.first;
			const Label& lb = (v_b == 1) ? w_b.second : w_b.first;
			int v_c = gate.func(v_a, v_b);
			const Label& lc = (v_c == 1) ? w_c.second : w_c.first;

			auto pad = HashGate(la.k, lb.k, gate.gate_id);
			auto entry = XorBytes(pad, LabelToBytes(lc));

			int idx = (static_cast<int>(la.p) << 1) | static_cast<int>(lb.p);
			table[idx] = entry;
		}
	}
	return table;
}

std::string LabelKey(const Label& label) {
	auto bytes = LabelToBytes(label);
	return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

GarbledCircuit GarbleCircuit(
	int num_wires, const std::vector<Gate>& gates, const std::vector<int>& output_wires) {
	GarbledCircuit gc;
	gc.wire_labels = GenerateWireLabels(num_wires);
	for (const auto& g : gates) {
		gc.tables.push_back(GarbleGate(g, gc.wire_labels));
	}

	// Step 5: output decoding table (label bytes -> bit).
	for (int w : output_wires) {
		const auto& pair = gc.wire_labels.at(w);
		gc.decoding[LabelKey(pair.first)] = 0;
		gc.decoding[LabelKey(pair.second)] = 1;
	}
	return gc;
}

Label SelectActiveLabel(const std::pair<Label, Label>& labels, int bit) {
	// 步骤 2：P1 发送自身输入对应的 active label。
	return (bit == 1) ? labels.second : labels.first;
}

Label SimulateOT(const std::pair<Label, Label>& labels, int choice_bit) {
	// 步骤 3：OT 占位实现（接收方仅获得选择的标签）。
	return (choice_bit == 1) ? labels.second : labels.first;
}

Label EvaluateGate(
	const Gate& gate,
	const std::array<std::array<std::uint8_t, kLabelBytes>, 4>& table,
	const Label& w_a,
	const Label& w_b) {
	// 步骤 4(a)：由 active 输入标签计算输出标签。
	int idx = (static_cast<int>(w_a.p) << 1) | static_cast<int>(w_b.p);
	auto pad = HashGate(w_a.k, w_b.k, gate.gate_id);
	auto out_bytes = XorBytes(pad, table[idx]);
	return BytesToLabel(out_bytes);
}

std::unordered_map<int, Label> EvaluateCircuit(
	const std::vector<Gate>& gates,
	const std::vector<std::array<std::array<std::uint8_t, kLabelBytes>, 4>>& tables,
	const std::unordered_map<int, Label>& active_inputs) {
	std::unordered_map<int, Label> active = active_inputs;
	for (std::size_t i = 0; i < gates.size(); ++i) {
		const auto& g = gates[i];
		const auto& t = tables[i];
		const auto& w_a = active.at(g.in_a);
		const auto& w_b = active.at(g.in_b);
		active[g.out] = EvaluateGate(g, t, w_a, w_b);
	}
	return active;
}

std::vector<int> DecodeOutputs(
	const std::unordered_map<int, Label>& active,
	const std::vector<int>& output_wires,
	const std::unordered_map<std::string, int>& decoding) {
	std::vector<int> outputs;
	outputs.reserve(output_wires.size());
	for (int w : output_wires) {
		auto bytes = LabelToBytes(active.at(w));
		std::string key(reinterpret_cast<const char*>(bytes.data()), bytes.size());
		outputs.push_back(decoding.at(key));
	}
	return outputs;
}

}  // namespace gc

int main() {
	// 单个 AND 门示例，对应完整协议流程。
	std::vector<gc::Gate> gates = {
		{0, 0, 1, 2, [](int a, int b) { return a & b; }},
	};
	std::vector<int> outputs = {2};

	// 步骤 1：P1 生成 GC 并发送给 P2。
	auto gc_data = gc::GarbleCircuit(3, gates, outputs);

	// 步骤 2：P1 发送自身输入（wire 0）的 active labels。
	int x = 1;
	std::unordered_map<int, gc::Label> active_inputs;
	active_inputs[0] = gc::SelectActiveLabel(gc_data.wire_labels.at(0), x);

	// 步骤 3：对 P2 输入（wire 1）执行 OT。
	int y = 0;
	active_inputs[1] = gc::SimulateOT(gc_data.wire_labels.at(1), y);

	// 步骤 4：P2 逐门评估混淆电路。
	auto active = gc::EvaluateCircuit(gates, gc_data.tables, active_inputs);

	// 步骤 5：解码最终输出。
	auto outputs_bits = gc::DecodeOutputs(active, outputs, gc_data.decoding);
	(void)outputs_bits;  // 示例保持无 I/O 侧效应
	return 0;
}

