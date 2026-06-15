// security-analyzer.js
// Xavfsizlik tahdidlarini aniqlovchi modul

class SecurityAnalyzer {
  constructor() {
    this.threats = [];
    this.suspiciousIPs = new Set();
    this.portScanDetection = {};
    this.dnsAnomalies = [];
    this.encryptionLevel = {};
  }

  // 🔴 XAVFSIZLIK TAHDIDINI ANIQLASH
  detectSecurityThreat(packet) {
    const threat = {
      id: Date.now(),
      timestamp: new Date().toISOString(),
      severity: 'LOW',
      type: 'UNKNOWN',
      source: packet.src,
      destination: packet.dst,
      protocol: packet.protocol,
      details: ''
    };

    // 1. DDoS HUJUMI ANIQLASH
    if (this.isHighVolumeAttack(packet.src)) {
      threat.severity = 'CRITICAL';
      threat.type = 'DDoS_ATTACK';
      threat.details = `${packet.src} dan ungachta paketlar yuborilmoqda`;
    }

    // 2. PORT SCANNING ANIQLASH
    else if (this.isPortScan(packet)) {
      threat.severity = 'HIGH';
      threat.type = 'PORT_SCAN';
      threat.details = `${packet.src} port scanningni bajarmoqda`;
    }

    // 3. DNS SPOOFING ANIQLASH
    else if (this.isDNSSpoofing(packet)) {
      threat.severity = 'HIGH';
      threat.type = 'DNS_SPOOFING';
      threat.details = `Shubhali DNS javob aniqlandi`;
    }

    // 4. SHUMLANGAN PROTOKOL ANIQLASH
    else if (this.hasWeakEncryption(packet)) {
      threat.severity = 'MEDIUM';
      threat.type = 'WEAK_ENCRYPTION';
      threat.details = `Notekis shifrlash protokoli: ${packet.protocol}`;
    }

    // 5. ANORMAL IP ACTIVITY
    else if (this.isAnomalousIP(packet.src)) {
      threat.severity = 'MEDIUM';
      threat.type = 'ANOMALOUS_BEHAVIOR';
      threat.details = `Noma'lum IP manzil ijrosiga urinish`;
    }

    if (threat.severity !== 'LOW') {
      this.threats.push(threat);
      this.suspiciousIPs.add(packet.src);
    }

    return threat;
  }

  // DDoS HUJUMINI ANIQLASH
  isHighVolumeAttack(ip) {
    const count = this.getIPPacketCount(ip);
    return count > 500; // 500+ paket = shubhali
  }

  // PORT SCANNING ANIQLASH
  isPortScan(packet) {
    const targetPorts = this.portScanDetection[packet.src] || {};
    const currentPort = this.extractPort(packet);

    if (!targetPorts[currentPort]) {
      targetPorts[currentPort] = 1;
      this.portScanDetection[packet.src] = targetPorts;
    } else {
      targetPorts[currentPort]++;
    }

    return Object.keys(targetPorts).length > 10; // 10+ turlicha port = scan
  }

  // DNS SPOOFING ANIQLASH
  isDNSSpoofing(packet) {
    if (!packet.protocol.includes('DNS')) return false;

    // TTL yoki response time anormalligini tekshirish
    return packet.ttl < 32 || packet.responseTime > 1000;
  }

  // NOTEKIS SHIFRLASH
  hasWeakEncryption(packet) {
    const weakProtocols = ['HTTP', 'FTP', 'TELNET', 'HTTP2'];
    return weakProtocols.some(p => packet.protocol.includes(p));
  }

  // ANORMAL IP XULQ
  isAnomalousIP(ip) {
    return ip.includes('192.168') === false &&
           ip.includes('10.0') === false &&
           ip.startsWith('172.16') === false;
  }

  getIPPacketCount(ip) {
    // IP uchun jami paket soni
    return 0; // aslida statistikadan olinadi
  }

  extractPort(packet) {
    // Paketdan port raqamini ajratib olish
    return packet.dstPort || 0;
  }
}

module.exports = SecurityAnalyzer;
