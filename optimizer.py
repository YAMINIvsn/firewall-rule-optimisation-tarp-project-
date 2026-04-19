import random
from collections import defaultdict
from sklearn.ensemble import IsolationForest

# ==============================
# NORMALIZE PACKET
# ==============================

def normalize_packet(packet):
    def get_val(keys, default):
        for k in keys:
            if k in packet and packet[k] not in ["", "-", None]:
                return str(packet[k]).lower()
        return default

    def get_int(keys):
        for k in keys:
            try:
                return int(packet.get(k, 0))
            except:
                continue
        return 0

    return {
        "protocol": get_val(["protocol","proto"], "any"),
        "service": get_val(["service","svc"], "any"),
        "src_ip": str(packet.get("src_ip","0.0.0.0")),
        "dst_ip": str(packet.get("dst_ip","0.0.0.0")),
        "src_port": get_int(["src_port","sport"]),
        "dst_port": get_int(["dst_port","dport"])
    }

# ==============================
# TRAFFIC ANALYZER
# ==============================

class TrafficAnalyzer:
    def __init__(self, rules, traffic_data):
        self.rules = rules
        self.traffic_data = [normalize_packet(p) for p in traffic_data]
        self.rule_hit_frequency = defaultdict(float)

    def packet_matches_rule(self, packet, rule):
        return (
            rule.get("protocol","any") in ["any", packet["protocol"]] and
            rule.get("service","any") in ["any", packet["service"]]
        )

    def compute_rule_hits(self):
        n = len(self.traffic_data)

        for i, packet in enumerate(self.traffic_data):
            weight = 1 + (i / n)

            for rule in self.rules:
                if self.packet_matches_rule(packet, rule):
                    self.rule_hit_frequency[int(rule["id"])] += weight
                    break

        return self.rule_hit_frequency

# ==============================
# LATENCY
# ==============================

def calculate_latency(order, hits):
    return sum(hits.get(int(r["id"]),0)*(i+1) for i,r in enumerate(order))

def calculate_throughput(hits, latency):
    total = sum(hits.values())
    return total/latency if latency else 0

# ==============================
# GREEDY
# ==============================

class GreedyOptimizer:
    def __init__(self, rules, hits):
        self.rules = rules
        self.hits = hits

    def optimize(self):
        return sorted(self.rules, key=lambda r: self.hits.get(int(r["id"]),0), reverse=True)

# ==============================
# GENETIC (FIXED)
# ==============================

class GeneticOptimizer:
    def __init__(self, rules, hits):
        self.rules = rules
        self.hits = hits
        self.population_size = min(80, max(20, len(rules)*2))
        self.generations = 40

    def fitness(self, chrom):
        return sum(self.hits.get(int(r["id"]),0)/(i+1) for i,r in enumerate(chrom))

    def optimize(self):
        population = [random.sample(self.rules,len(self.rules)) for _ in range(self.population_size)]

        for _ in range(self.generations):

            population.sort(key=self.fitness, reverse=True)

            elite = population[:int(0.2*self.population_size)]
            new_pop = elite.copy()

            while len(new_pop) < self.population_size:
                parent = random.choice(elite).copy()

                if random.random() < 0.2:
                    i,j = random.sample(range(len(parent)),2)
                    parent[i], parent[j] = parent[j], parent[i]

                new_pop.append(parent)

            population = new_pop

        return max(population, key=self.fitness)

# ==============================
# RL (SAFE)
# ==============================

class RLAgent:
    def __init__(self, hits):
        self.hits = hits
        self.episodes = 100

    def optimize(self, order):
        best = order[:]
        best_lat = calculate_latency(best, self.hits)

        for _ in range(self.episodes):
            new = best[:]
            i,j = random.sample(range(len(new)),2)
            new[i], new[j] = new[j], new[i]

            lat = calculate_latency(new, self.hits)

            if lat < best_lat:
                best, best_lat = new, lat

        return best

# ==============================
# ANOMALY
# ==============================

class AnomalyDetector:
    def __init__(self, data):
        self.data = [normalize_packet(p) for p in data]

    def detect(self):
        if len(self.data) < 20:
            return []

        contam = min(0.2, max(0.02, 50/len(self.data)))

        proto_map = {p:i for i,p in enumerate(set(x["protocol"] for x in self.data))}
        svc_map = {s:i for i,s in enumerate(set(x["service"] for x in self.data))}

        X=[]
        for p in self.data:
            X.append([
                proto_map[p["protocol"]],
                svc_map[p["service"]],
                hash(p["src_ip"])%1000,
                hash(p["dst_ip"])%1000,
                p["dst_port"]
            ])

        model = IsolationForest(contamination=contam, random_state=42)
        pred = model.fit_predict(X)

        return [{"row":i} for i,v in enumerate(pred) if v==-1]

# ==============================
# MAIN
# ==============================

def hybrid_optimize(rules, traffic):

    # Fix IDs
    for i,r in enumerate(rules):
        r["id"] = int(r.get("id", i+1))

    analyzer = TrafficAnalyzer(rules, traffic)
    hits = dict(analyzer.compute_rule_hits())

    # Initial
    init_lat = calculate_latency(rules, hits)

    # Greedy
    greedy_rules = GreedyOptimizer(rules, hits).optimize()
    greedy_lat = calculate_latency(greedy_rules, hits)

    # GA
    ga_rules = GeneticOptimizer(greedy_rules, hits).optimize()
    ga_lat = calculate_latency(ga_rules, hits)

    # RL ✅ FIXED
    rl = RLAgent(hits)
    final_rules = rl.optimize(ga_rules)
    final_lat = calculate_latency(final_rules, hits)

    # SAFETY
    if final_lat > greedy_lat:
        final_rules = greedy_rules
        final_lat = greedy_lat

    # Throughput
    init_tp = calculate_throughput(hits, init_lat)
    final_tp = calculate_throughput(hits, final_lat)

    anomalies = AnomalyDetector(traffic).detect()

    return {
        "initial_latency": int(init_lat),
        "greedy_latency": int(greedy_lat),
        "ga_latency": int(ga_lat),
        "rl_latency": int(final_lat),
        "initial_throughput": round(init_tp,4),
        "optimized_throughput": round(final_tp,4),
        "optimized_rules": final_rules,
        "top_rules": sorted(hits.items(), key=lambda x:x[1], reverse=True)[:10],
        "anomaly_count": len(anomalies)
    }