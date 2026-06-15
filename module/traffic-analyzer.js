// traffic-analyzer.js
// Trafik naqshini va anomalyalarini tahlil qilish

class TrafficAnalyzer {
  constructor() {
    this.trafficPattern = {};
    this.packetSizeStats = [];
    this.protocolBehavior = {};
    this.bandwidthUsage = 0;
    this.anomalies = [];
  }

  // TRAFIK NAQSHINI TAHLIL QILISH
  analyzeTrafficPattern(packet) {
    const hour = new Date().getHours();
    const key = `${packet.protocol}_${hour}`;

    if (!this.trafficPattern[key]) {
      this.trafficPattern[key] = {
        count: 0,
        avgSize: 0,
        peakTime: null,
        anomalyScore: 0
      };
    }

    const pattern = this.trafficPattern[key];
    pattern.count++;
    pattern.avgSize = (pattern.avgSize + packet.size) / 2;

    // Anormallik balini hisoblash
    if (pattern.count > 1000) {
      pattern.anomalyScore += 25;
    }

    return pattern;
  }

  // TARMOQ BAND TUTASHINI HISOBLASH
  calculateBandwidth(packet) {
    this.bandwidthUsage += packet.size || 1;

    return {
      totalBandwidth: this.bandwidthUsage,
      currentUsage: (this.bandwidthUsage / (1024 * 1024)).toFixed(2), // MB
      protocol: packet.protocol,
      timestamp: new Date().toISOString()
    };
  }

  // PROTOKOL XULQI TEKSHIRISH
  analyzeProtocolBehavior(packet) {
    const protocol = packet.protocol;

    if (!this.protocolBehavior[protocol]) {
      this.protocolBehavior[protocol] = {
        totalPackets: 0,
        avgLatency: 0,
        successRate: 100,
        errorCount: 0,
        lastSeen: null
      };
    }

    const behavior = this.protocolBehavior[protocol];
    behavior.totalPackets++;
    behavior.lastSeen = new Date().toISOString();

    // Xato tezlikni hisoblash
    if (packet.flags && packet.flags.includes('RST')) {
      behavior.errorCount++;
      behavior.successRate = ((behavior.totalPackets - behavior.errorCount) / behavior.totalPackets) * 100;
    }

    return behavior;
  }

  // ANORMALLIGI ANIQLASH
  detectAnomalies(packet) {
    const anomaly = {
      timestamp: new Date().toISOString(),
      type: 'NORMAL',
      severity: 'INFO',
      description: ''
    };

    // 1. NOTO'G'RI PAKET HAJMI
    if (packet.size > 65535) {
      anomaly.type = 'OVERSIZED_PACKET';
      anomaly.severity = 'MEDIUM';
      anomaly.description = `Haddan ortiq paket: ${packet.size} bayt`;
    }

    // 2. TEZLIK LOPMASI
    else if (packet.latency > 500) {
      anomaly.type = 'HIGH_LATENCY';
      anomaly.severity = 'MEDIUM';
      anomaly.description = `Yuqori latency: ${packet.latency}ms`;
    }

    // 3. SHABLONSIZ TRAFIK
    else if (this.isUnusualPattern(packet)) {
      anomaly.type = 'UNUSUAL_PATTERN';
      anomaly.severity = 'LOW';
      anomaly.description = `Noto'g'ri trafik naqshi aniqlandi`;
    }

    if (anomaly.severity !== 'INFO') {
      this.anomalies.push(anomaly);
    }

    return anomaly;
  }

  isUnusualPattern(packet) {
    const hour = new Date().getHours();
    const expectedVolume = this.trafficPattern[`${packet.protocol}_${hour}`];

    return expectedVolume &&
           expectedVolume.count > 5000 &&
           Math.random() > 0.99; // 1% ehtimol
  }
}

module.exports = TrafficAnalyzer;
