// main.cpp
#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <iomanip>
#include <cctype>
#include <cstdint>
#include <algorithm>
#include <stdexcept>
#include <system_error>
#include <cerrno>
#include <cstring>

// POSIX sockets (Linux/macOS)
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

struct ProcessorState {
    int32_t regs[32] = {0};
    size_t pc = 0;
};

struct VMConfig {
    int exec_slice = 1;
    std::string binary_path;
};

struct VM {
    VMConfig config;
    std::vector<std::string> instructions;
    ProcessorState state;
    bool finished = false;
    std::string snapshot_path;
};

// --- Protocol constants for migration ---
static constexpr uint32_t PROTO_MAGIC   = 0x564D4C49; // "VMLI"
static constexpr uint32_t PROTO_VERSION = 1;

// ----------------- Utils -----------------
static inline std::string ltrim(std::string s) {
    s.erase(s.begin(), std::find_if(s.begin(), s.end(),
        [](unsigned char ch){ return !std::isspace(ch); }));
    return s;
}
static inline std::string rtrim(std::string s) {
    s.erase(std::find_if(s.rbegin(), s.rend(),
        [](unsigned char ch){ return !std::isspace(ch); }).base(), s.end());
    return s;
}
static inline std::string trim(std::string s) { return rtrim(ltrim(std::move(s))); }

static inline void strip_comment(std::string &line) {
    auto pos = line.find('#');
    if (pos != std::string::npos) line.erase(pos);
}

static inline bool is_integer(const std::string& s) {
    if (s.empty()) return false;
    size_t i = 0;
    if (s[i] == '+' || s[i] == '-') ++i;
    bool any = false;
    for (; i < s.size(); ++i) {
        if (!std::isdigit(static_cast<unsigned char>(s[i]))) return false;
        any = true;
    }
    return any;
}

static inline int32_t parse_int32(const std::string& s) {
    int64_t val = 0;
    std::stringstream ss(s);
    if (s.size() > 2 && (s[0]=='0') && (s[1]=='x' || s[1]=='X')) {
        ss >> std::hex >> val;
    } else {
        ss >> val;
    }
    return static_cast<int32_t>(val);
}

static inline std::vector<std::string> split_operands(const std::string& ops) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : ops) {
        if (c == ',') {
            out.push_back(trim(cur));
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) out.push_back(trim(cur));
    return out;
}

// ----------------- VM Core -----------------
static const std::vector<std::string> mips_registers = {
    "$zero", "$at", "$v0", "$v1", "$a0", "$a1", "$a2", "$a3",
    "$t0", "$t1", "$t2", "$t3", "$t4", "$t5", "$t6", "$t7",
    "$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7",
    "$t8", "$t9", "$k0", "$k1", "$gp", "$sp", "$fp", "$ra"
};

static int reg_from_name(const std::string& tok) {
    if (tok.empty()) return -1;

    if (tok[0] == '$') {
        if (tok.size() > 1 && std::isdigit(static_cast<unsigned char>(tok[1]))) {
            int n = std::stoi(tok.substr(1));
            return (n >= 0 && n < 32) ? n : -1;
        }
        for (int i = 0; i < 32; ++i) {
            if (tok == mips_registers[i]) return i;
        }
        return -1;
    }
    if ((tok[0] == 'R' || tok[0] == 'r') && tok.size() > 1 && std::isdigit(static_cast<unsigned char>(tok[1]))) {
        int n = std::stoi(tok.substr(1));
        return (n >= 0 && n < 32) ? n : -1;
    }
    return -1;
}

static void pretty_print_full_table(const ProcessorState& state) {
    std::cout << "--- Processor State ---\n";
    for (int i = 0; i < 32; ++i) {
        std::cout << "R" << std::setw(2) << std::setfill('0') << i
                  << ": " << std::setw(10) << std::setfill(' ')
                  << state.regs[i];
        if ((i + 1) % 4 == 0)
            std::cout << "\n";
        else
            std::cout << "\t";
    }
    std::cout << "PC: " << state.pc << "\n";
    std::cout << "-----------------------\n";
}

static inline void write_reg(ProcessorState& st, int rd, int32_t value) {
    if (rd == 0) return; // R0 is hard-wired to 0
    st.regs[rd] = value;
}

VMConfig parse_config(const std::string& config_path) {
    VMConfig config;
    std::ifstream infile(config_path);
    if (!infile) {
        std::cerr << "Error: cannot open config file " << config_path << "\n";
        return config;
    }
    std::string line;
    while (std::getline(infile, line)) {
        strip_comment(line);
        line = trim(line);
        if (line.empty()) continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim(line.substr(0, eq));
        std::string value = trim(line.substr(eq + 1));
        if (key == "vm_exec_slice_in_instructions") {
            try { config.exec_slice = std::stoi(value); } catch (...) {}
            if (config.exec_slice <= 0) config.exec_slice = 1;
        } else if (key == "vm_binary") {
            config.binary_path = value;
        }
    }
    return config;
}

std::vector<std::string> read_assembly(const std::string& path) {
    std::vector<std::string> lines;
    std::ifstream infile(path);
    if (!infile) {
        std::cerr << "Error: cannot open assembly file " << path << "\n";
        return lines;
    }
    std::string line;
    while (std::getline(infile, line)) {
        strip_comment(line);
        line = trim(line);
        if (!line.empty()) lines.push_back(line);
    }
    return lines;
}

// Save snapshot to file (stores the PC we pass in)
static void save_snapshot(const std::string& filename,
                          const ProcessorState& st,
                          size_t pc_to_save,
                          const std::string& program_path) {
    std::ofstream out(filename, std::ios::binary);
    if (!out) {
        std::cerr << "Error: cannot write snapshot " << filename << "\n";
        return;
    }
    out.write(reinterpret_cast<const char*>(&st.regs), sizeof(st.regs));
    out.write(reinterpret_cast<const char*>(&pc_to_save), sizeof(pc_to_save));
    size_t len = program_path.size();
    out.write(reinterpret_cast<const char*>(&len), sizeof(len));
    out.write(program_path.c_str(), len);
    out.close();
    std::cout << "[Snapshot saved to " << filename << "]\n";
}

// Load snapshot from file
static bool load_snapshot(const std::string& filename, ProcessorState& st, std::string& expected_prog) {
    std::ifstream in(filename, std::ios::binary);
    if (!in) {
        std::cerr << "Error: cannot open snapshot " << filename << "\n";
        return false;
    }
    in.read(reinterpret_cast<char*>(&st.regs), sizeof(st.regs));
    in.read(reinterpret_cast<char*>(&st.pc), sizeof(st.pc));
    size_t len = 0;
    in.read(reinterpret_cast<char*>(&len), sizeof(len));
    expected_prog.resize(len);
    in.read(&expected_prog[0], len);
    in.close();
    return true;
}

// ----------------- Networking helpers -----------------
struct NetAddr {
    std::string ip;
    uint16_t port = 0;
};

static bool parse_ip_port(const std::string& s, NetAddr& out) {
    auto pos = s.rfind(':');
    if (pos == std::string::npos) return false;
    out.ip = s.substr(0, pos);
    if (out.ip.empty()) return false;
    try {
        int p = std::stoi(s.substr(pos + 1));
        if (p < 0 || p > 65535) return false;
        out.port = static_cast<uint16_t>(p);
        return true;
    } catch (...) { return false; }
}

static void send_all(int fd, const void* buf, size_t len) {
    const char* p = static_cast<const char*>(buf);
    while (len) {
        ssize_t n = ::send(fd, p, len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            throw std::system_error(errno, std::generic_category(), "send");
        }
        p += n; len -= static_cast<size_t>(n);
    }
}
static void recv_all(int fd, void* buf, size_t len) {
    char* p = static_cast<char*>(buf);
    while (len) {
        ssize_t n = ::recv(fd, p, len, 0);
        if (n == 0) throw std::runtime_error("peer closed");
        if (n < 0) {
            if (errno == EINTR) continue;
            throw std::system_error(errno, std::generic_category(), "recv");
        }
        p += n; len -= static_cast<size_t>(n);
    }
}

static void migrate_send(const ProcessorState& st,
                         size_t next_pc,
                         const std::string& program_path,
                         const NetAddr& dst)
{
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) throw std::system_error(errno, std::generic_category(), "socket");

    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(dst.port);
    if (::inet_pton(AF_INET, dst.ip.c_str(), &sin.sin_addr) != 1) {
        ::close(fd);
        throw std::runtime_error("invalid IP for MIGRATE");
    }
    if (::connect(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) < 0) {
        ::close(fd);
        throw std::system_error(errno, std::generic_category(), "connect");
    }

    try {
        uint32_t magic = htonl(PROTO_MAGIC);
        uint32_t ver   = htonl(PROTO_VERSION);
        send_all(fd, &magic, sizeof(magic));
        send_all(fd, &ver,   sizeof(ver));

        // regs
        send_all(fd, st.regs, sizeof(st.regs));

        // pc as u64 in network order
        uint64_t pc64 = static_cast<uint64_t>(next_pc);
        uint32_t pc_hi = htonl(static_cast<uint32_t>(pc64 >> 32));
        uint32_t pc_lo = htonl(static_cast<uint32_t>(pc64 & 0xffffffffULL));
        send_all(fd, &pc_hi, sizeof(pc_hi));
        send_all(fd, &pc_lo, sizeof(pc_lo));

        // program path
        uint32_t plen = htonl(static_cast<uint32_t>(program_path.size()));
        send_all(fd, &plen, sizeof(plen));
        if (!program_path.empty()) {
            send_all(fd, program_path.data(), program_path.size());
        }
        std::cout << "[MIGRATE] Sent state to " << dst.ip << ":" << dst.port << "\n";
    } catch (...) {
        ::close(fd);
        throw;
    }
    ::close(fd);
}

static bool migrate_receive_once(int listen_fd, ProcessorState& out_st, size_t& out_pc, std::string& out_prog) {
    sockaddr_in peer{}; socklen_t pl = sizeof(peer);
    int fd = ::accept(listen_fd, reinterpret_cast<sockaddr*>(&peer), &pl);
    if (fd < 0) {
        if (errno == EINTR) return false;
        throw std::system_error(errno, std::generic_category(), "accept");
    }

    uint32_t magic=0, ver=0;
    recv_all(fd, &magic, sizeof(magic)); magic = ntohl(magic);
    recv_all(fd, &ver,   sizeof(ver));   ver   = ntohl(ver);
    if (magic != PROTO_MAGIC || ver != PROTO_VERSION) {
        std::cerr << "[MIGRATE] Bad protocol header\n";
        ::close(fd);
        return false;
    }

    recv_all(fd, out_st.regs, sizeof(out_st.regs));
    uint32_t pc_hi=0, pc_lo=0;
    recv_all(fd, &pc_hi, sizeof(pc_hi));
    recv_all(fd, &pc_lo, sizeof(pc_lo));
    uint64_t pc64 = (static_cast<uint64_t>(ntohl(pc_hi)) << 32) | static_cast<uint64_t>(ntohl(pc_lo));
    out_pc = static_cast<size_t>(pc64);

    uint32_t plen=0;
    recv_all(fd, &plen, sizeof(plen)); plen = ntohl(plen);
    out_prog.assign(plen, '\0');
    if (plen) recv_all(fd, out_prog.data(), plen);

    char ipbuf[INET_ADDRSTRLEN]{};
    ::inet_ntop(AF_INET, &peer.sin_addr, ipbuf, sizeof(ipbuf));
    std::cout << "[MIGRATE] Received state from " << ipbuf << ":" << ntohs(peer.sin_port) << "\n";

    ::close(fd);
    return true;
}

static int start_listen_socket(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) throw std::system_error(errno, std::generic_category(), "socket");
    int on = 1; ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_ANY);
    sin.sin_port = htons(port);

    if (::bind(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) < 0) {
        ::close(fd);
        throw std::system_error(errno, std::generic_category(), "bind");
    }
    if (::listen(fd, 1) < 0) {
        ::close(fd);
        throw std::system_error(errno, std::generic_category(), "listen");
    }
    std::cout << "[MIGRATE] Receiver listening on port " << port << "\n";
    return fd;
}

// --------------- Instruction Emulator ---------------
static bool emulate_one(const std::string& instr_line,
                        ProcessorState& st,
                        const std::string& program_path,
                        bool& did_migrate)
{
    std::string s = instr_line;
    std::string op;
    {
        std::istringstream iss(s);
        iss >> op;
    }
    std::string op_upper = op;
    std::transform(op_upper.begin(), op_upper.end(), op_upper.begin(), ::toupper);

    std::string ops;
    if (s.size() > op.size()) ops = trim(s.substr(op.size()));

    if (op_upper == "DUMP_PROCESSOR_STATE") {
        pretty_print_full_table(st);
        return true;
    }

    auto operands = split_operands(ops);

    // --- MIGRATE IP:PORT ---
    if (op_upper == "MIGRATE") {
        if (operands.size() != 1) return false;
        NetAddr addr{};
        if (!parse_ip_port(operands[0], addr)) {
            std::cerr << "Error: MIGRATE expects IP:PORT\n";
            return false;
        }
        try {
            size_t next_pc = st.pc + 1; // resume AFTER MIGRATE
            migrate_send(st, next_pc, program_path, addr);
            did_migrate = true; // signal caller to stop this VM locally
            return true;
        } catch (const std::exception& e) {
            std::cerr << "MIGRATE failed: " << e.what() << "\n";
            return false;
        }
    }

    // helpers
    auto binop_rrr = [&](auto func)->bool {
        if (operands.size() != 3) return false;
        int rd = reg_from_name(operands[0]);
        int rs = reg_from_name(operands[1]);
        int rt = reg_from_name(operands[2]);
        if (rd < 0 || rs < 0 || rt < 0) return false;
        int32_t res = func(st.regs[rs], st.regs[rt]);
        write_reg(st, rd, res);
        return true;
    };

    auto binop_rri_or_orr = [&](auto func_rr, auto func_ri)->bool {
        if (operands.size() != 3) return false;
        int rd = reg_from_name(operands[0]);
        if (rd < 0) return false;
        int rs = reg_from_name(operands[1]);
        if (rs < 0) return false;

        int rt = reg_from_name(operands[2]);
        if (rt >= 0) {
            int32_t res = func_rr(st.regs[rs], st.regs[rt]);
            write_reg(st, rd, res);
            return true;
        }
        if (!is_integer(operands[2]) && !(operands[2].rfind("0x",0)==0 || operands[2].rfind("0X",0)==0)) return false;
        int32_t imm = parse_int32(operands[2]);
        int32_t res = func_ri(st.regs[rs], imm);
        write_reg(st, rd, res);
        return true;
    };

    if (op_upper == "SNAPSHOT") {
        if (operands.size() != 1) return false;
        size_t pc_next = st.pc + 1;          // resume AFTER SNAPSHOT
        save_snapshot(operands[0], st, pc_next, program_path);
        return true;
    } else if (op_upper == "LI") {
        if (operands.size() != 2) return false;
        int rd = reg_from_name(operands[0]);
        if (rd < 0) return false;
        if (!is_integer(operands[1]) && !(operands[1].rfind("0x",0)==0 || operands[1].rfind("0X",0)==0)) return false;
        int32_t imm = parse_int32(operands[1]);
        write_reg(st, rd, imm);
        return true;
    } else if (op_upper == "ADD") {
        return binop_rrr([](int32_t a, int32_t b){ return (int32_t)(a + b); });
    } else if (op_upper == "SUB") {
        return binop_rrr([](int32_t a, int32_t b){ return (int32_t)(a - b); });
    } else if (op_upper == "ADDI") {
        if (operands.size() != 3) return false;
        int rd = reg_from_name(operands[0]);
        int rs = reg_from_name(operands[1]);
        if (rd < 0 || rs < 0) return false;
        if (!is_integer(operands[2]) && !(operands[2].rfind("0x",0)==0 || operands[2].rfind("0X",0)==0)) return false;
        write_reg(st, rd, (int32_t)(st.regs[rs] + parse_int32(operands[2])));
        return true;
    } else if (op_upper == "MUL") {
        return binop_rrr([](int32_t a, int32_t b){ return (int32_t)(a * b); });
    } else if (op_upper == "AND") {
        return binop_rrr([](int32_t a, int32_t b){ return (int32_t)(a & b); });
    } else if (op_upper == "OR") {
        return binop_rri_or_orr(
            [](int32_t a, int32_t b){ return (int32_t)(a | b); },
            [](int32_t a, int32_t imm){ return (int32_t)(a | imm); }
        );
    } else if (op_upper == "ORI") {
        if (operands.size() != 3) return false;
        int rd = reg_from_name(operands[0]);
        int rs = reg_from_name(operands[1]);
        if (rd < 0 || rs < 0) return false;
        if (!is_integer(operands[2]) && !(operands[2].rfind("0x",0)==0 || operands[2].rfind("0X",0)==0)) return false;
        write_reg(st, rd, (int32_t)(st.regs[rs] | parse_int32(operands[2])));
        return true;
    } else if (op_upper == "XOR") {
        return binop_rrr([](int32_t a, int32_t b){ return (int32_t)(a ^ b); });
    } else if (op_upper == "SLL") {
        if (operands.size() != 3) return false;
        int rd = reg_from_name(operands[0]);
        int rt = reg_from_name(operands[1]);
        if (rd < 0 || rt < 0) return false;
        if (!is_integer(operands[2])) return false;
        uint32_t shamt = static_cast<uint32_t>(std::stoi(operands[2])) & 31u;
        write_reg(st, rd, (int32_t)((uint32_t)st.regs[rt] << shamt));
        return true;
    } else if (op_upper == "SRL") {
        if (operands.size() != 3) return false;
        int rd = reg_from_name(operands[0]);
        int rt = reg_from_name(operands[1]);
        if (rd < 0 || rt < 0) return false;
        if (!is_integer(operands[2])) return false;
        uint32_t shamt = static_cast<uint32_t>(std::stoi(operands[2])) & 31u;
        write_reg(st, rd, (int32_t)((uint32_t)st.regs[rt] >> shamt));
        return true;
    }

    // Unknown instruction falls through (kept for compatibility with your original)
    std::cout << "" << instr_line << "\n";
    return false;
}

// ----------------- Main -----------------
int main(int argc, char* argv[]) {
    std::vector<VM> vms;
    int listen_port = -1;

    // Parse args: -v <config> [-s snapshot] [-p port]
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "-v" && i + 1 < argc) {
            std::string config_path = argv[++i];
            VMConfig cfg = parse_config(config_path);
            if (cfg.binary_path.empty()) {
                std::cerr << "Error: vm_binary not specified in " << config_path << "\n";
                return 1;
            }
            VM vm;
            vm.config = cfg;
            vms.push_back(std::move(vm));
        } else if (std::string(argv[i]) == "-s" && i + 1 < argc) {
            if (vms.empty()) {
                std::cerr << "Error: -s must follow a -v <config>\n";
                return 1;
            }
            vms.back().snapshot_path = argv[++i];
        } else if (std::string(argv[i]) == "-p" && i + 1 < argc) {
            try { listen_port = std::stoi(argv[++i]); }
            catch (...) { listen_port = -1; }
            if (listen_port < 0 || listen_port > 65535) listen_port = -1;
        }
    }

    if (vms.empty() && listen_port < 0) {
        std::cerr << "No VMs specified. Usage: myvmm -v config_file_vm1 [-s snapshot_vm1] [-p listen_port]\n";
        return 1;
    }

    // If acting as a pure receiver: block waiting for a migrated VM
    int listen_fd = -1;
    if (listen_port >= 0 && vms.empty()) {
        try { listen_fd = start_listen_socket(static_cast<uint16_t>(listen_port)); }
        catch (const std::exception& e) {
            std::cerr << "Failed to start receiver: " << e.what() << "\n";
            return 1;
        }
        ProcessorState recv_st{};
        size_t recv_pc = 0;
        std::string recv_prog;
        bool ok = false;
        try { ok = migrate_receive_once(listen_fd, recv_st, recv_pc, recv_prog); }
        catch (const std::exception& e) {
            std::cerr << "Receive error: " << e.what() << "\n";
            ::close(listen_fd);
            return 1;
        }
        if (!ok) {
            std::cerr << "No migration received.\n";
            ::close(listen_fd);
            return 1;
        }
        VM vm{};
        vm.config.binary_path = recv_prog;
        vm.instructions = read_assembly(vm.config.binary_path);
        vm.state = recv_st;
        vm.state.pc = recv_pc;
        vm.config.exec_slice = 1;
        vms.push_back(std::move(vm));
        ::close(listen_fd);
        listen_fd = -1;
    }

    // Load instructions and snapshot if provided for locally specified VMs
    for (auto& vm : vms) {
        vm.instructions = read_assembly(vm.config.binary_path);

        if (!vm.snapshot_path.empty()) {
            std::string snapshot_prog;
            if (load_snapshot(vm.snapshot_path, vm.state, snapshot_prog)) {
                if (!snapshot_prog.empty() && snapshot_prog != vm.config.binary_path) {
                    std::cerr << "Error: snapshot program mismatch! (" << snapshot_prog
                              << " vs " << vm.config.binary_path << ")\n";
                    return 1;
                }
                std::cout << "[Restored snapshot " << vm.snapshot_path << " for program "
                          << vm.config.binary_path << "]\n";
            }
        }
    }

    // Run
    size_t remaining = vms.size();
    while (remaining > 0) {
        for (size_t i = 0; i < vms.size(); ++i) {
            VM& vm = vms[i];
            if (vm.finished) continue;

            int slice = std::max(1, vm.config.exec_slice);
            int executed = 0;
            while (executed < slice) {
                if (vm.state.pc >= vm.instructions.size()) {
                    vm.finished = true;
                    --remaining;
                    break;
                }
                const std::string& line = vm.instructions[vm.state.pc];
                bool did_migrate = false;
                emulate_one(line, vm.state, vm.config.binary_path, did_migrate);
                ++vm.state.pc;
                ++executed;
                if (did_migrate) {
                    vm.finished = true;
                    --remaining;
                    break;
                }
            }
        }
    }

    if (listen_fd >= 0) ::close(listen_fd);
    return 0;
}
