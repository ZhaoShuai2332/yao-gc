// Yao 混淆电路：GC 生成。
// 本文件严格对应图 3.1（GC generation），强调可验证性与可读性。

#include <array>
#include <cstdint>
#include <functional>
#include <random>
#include <stdexcept>
#include <unordered_map>
#include <utility>
#include <vector>

namespace gc {

constexpr std::size_t kKeySize = 16;      // 128-bit key
constexpr std::size_t kLabelBytes = 17;   // key bytes + 1 byte p-bit

struct Label {
	std::array<std::uint8_t, kKeySize> k;
	std::uint8_t p;  // point-and-permute 位
};

struct Gate {
	int gate_id;
	int in_a;
	int in_b;
	int out;
	std::function<int(int, int)> func;
};

// 确定性的非密码哈希，用作 PRF 风格 pad 的简化实现。
// 该实现依赖最少；真实场景可替换为 SHA-256。
std::array<std::uint8_t, kLabelBytes> HashGate(
	const std::array<std::uint8_t, kKeySize>& k_a,
	const std::array<std::uint8_t, kKeySize>& k_b,
	int gate_id) {
	std::uint64_t h = 1469598103934665603ULL; // FNV-1a basis
	auto mix = [&h](std::uint8_t b) {
		h ^= static_cast<std::uint64_t>(b);
		h *= 1099511628211ULL;
	};
	for (auto b : k_a) mix(b);
	for (auto b : k_b) mix(b);
	for (int i = 0; i < 4; ++i) mix(static_cast<std::uint8_t>((gate_id >> (8 * i)) & 0xFF));

	std::array<std::uint8_t, kLabelBytes> out{};
	for (std::size_t i = 0; i < kLabelBytes; ++i) {
		// 通过 xorshift 扩展生成 label 长度的字节序列。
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

WireLabels GenerateWireLabels(int num_wires) {
	// 步骤 1：随机生成线标签，并令 p^1 = p^0 xor 1。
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
	// 步骤 2(b)：构造 G_i 的混淆表（point-and-permute 排序）。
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

struct GarbledCircuit {
	WireLabels wire_labels;
	std::vector<std::array<std::array<std::uint8_t, kLabelBytes>, 4>> tables;
	std::unordered_map<std::string, int> decoding;
};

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

	// 输出解码表：label bytes -> 明文比特。
	for (int w : output_wires) {
		const auto& pair = gc.wire_labels.at(w);
		gc.decoding[LabelKey(pair.first)] = 0;
		gc.decoding[LabelKey(pair.second)] = 1;
	}
	return gc;
}

}  // namespace gc

int main() {
	// 最小示例：AND 门，输入 0/1 输出到 2。
	std::vector<gc::Gate> gates = {
		{0, 0, 1, 2, [](int a, int b) { return a & b; }},
	};
	std::vector<int> outputs = {2};

	auto gc_data = gc::GarbleCircuit(3, gates, outputs);
	(void)gc_data;  // 示例保持无 I/O 侧效应
	return 0;
}

