const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const { spawn } = require("child_process");
let tlsScoreSum = 0;
let tlsCount = 0;
let sshAttempts = {};
let protoSum = 0;
let protoCount = 0;
const SecurityAnalyzer = require("./module/security-analyzer");
const TrafficAnalyzer = require("./module/traffic-analyzer");
const ProtocolAnalyzer = require("./module/protocol-analyzer");
const IPIntelligence = require("./module/ip-intelligence");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

app.use(express.static("public"));

/* =========================
   INIT MODULES
========================= */
const securityAnalyzer = new SecurityAnalyzer();
const trafficAnalyzer = new TrafficAnalyzer();
const protocolAnalyzer = new ProtocolAnalyzer();
const ipIntelligence = new IPIntelligence();

/* LINK IP STATS TO SECURITY MODULE */
securityAnalyzer.setIPStats = (stats) => {
  securityAnalyzer.ipStats = stats;
};

/* =========================
   STATS
========================= */
let stats = {
  TLS: 0, HTTP: 0, HTTPS: 0, SSH: 0, DNS: 0,
  TCP: 0, UDP: 0, ICMP: 0, ARP: 0, FTP: 0, OTHER: 0
};

let tlsVersions = {
  TLS10: 0,
  TLS11: 0,
  TLS12: 0,
  TLS13: 0
};

let vpnStats = {
  OpenVPN: 0,
  WireGuard: 0,
  IPsec: 0
};

let ipStats = {};
let threats = [];
let packetCount = 0;

/* =========================
   TSHARK
========================= */
const tshark = spawn(
  "C:\\Program Files\\Wireshark\\tshark.exe",
  [
    "-i", "4",
    "-T", "fields",

    "-e", "frame.time",
    "-e", "ip.src",
    "-e", "ip.dst",
    "-e", "_ws.col.Protocol",
    "-e", "frame.len",

    "-e", "tls.handshake.version",
    "-e", "tls.handshake.ciphersuite",

    "-e", "tcp.srcport",
    "-e", "tcp.dstport",

    "-e", "ssh.protocol",
    "-e", "dns.qry.name",

    "-E", "separator=\t"
  ]
);

/* =========================
   PACKET PROCESS
========================= */
tshark.stdout.on("data", (data) => {
  const lines = data.toString().split("\n");

  lines.forEach(line => {
    const p = line.split("\t");
    if (p.length < 4) return;

    const packet = {
      time: p[0],
      src: p[1],
      dst: p[2],
      protocol: (p[3] || "").toUpperCase(),
      size: parseInt(p[4]) || 0,

      tlsVersion: p[5],
      cipherSuite: p[6],

      srcPort: p[7],
      dstPort: p[8],

      sshVersion: p[9],
      domain: p[10]
    };

    packetCount++;

    if (packet.protocol.includes("SSH")) {

      sshAttempts[packet.src] = (sshAttempts[packet.src] || 0) + 1;

      if (sshAttempts[packet.src] > 20) {

        io.emit("threat", {
          type: "SSH_BRUTE_FORCE",
          severity: "HIGH",
          source: packet.src,
          details: "Ko‘p SSH urinishlar aniqlandi"
        });

      }
    }

    protoSum += protocolScore(packet);
    protoCount++;

    if (detectVPN(packet)) {

      vpnStats.IPsec++;

    }

    /* =========================
       PROTOCOL STATS
    ========================= */
    if (packet.protocol.includes("TLS")) stats.TLS++;
    else if (packet.protocol.includes("HTTP")) stats.HTTP++;
    else if (packet.protocol.includes("HTTPS")) stats.HTTPS++;
    else if (packet.protocol.includes("SSH")) stats.SSH++;
    else if (packet.protocol.includes("DNS")) stats.DNS++;
    else if (packet.protocol.includes("TCP")) stats.TCP++;
    else if (packet.protocol.includes("UDP")) stats.UDP++;
    else if (packet.protocol.includes("ICMP")) stats.ICMP++;
    else if (packet.protocol.includes("ARP")) stats.ARP++;
    else if (packet.protocol.includes("FTP")) stats.FTP++;
    else stats.OTHER++;

    if (
      packet.protocol.includes("OPENVPN")
    ) {
      vpnStats.OpenVPN++;
    }

    if (packet.tlsVersion) {
      tlsScoreSum += calculateTLSSecurity(packet);
      tlsCount++;
    }

    if (
      packet.protocol.includes("WIREGUARD")
    ) {
      vpnStats.WireGuard++;
    }

    if (
      packet.protocol.includes("ISAKMP") ||
      packet.protocol.includes("IPSEC")
    ) {
      vpnStats.IPsec++;
    }

    if (packet.src) {
      ipStats[packet.src] = (ipStats[packet.src] || 0) + 1;
    }

    if (packet.tlsVersion) {

      switch (packet.tlsVersion) {

        case "0x0301":
          tlsVersions.TLS10++;
          break;

        case "0x0302":
          tlsVersions.TLS11++;
          break;

        case "0x0303":
          tlsVersions.TLS12++;
          break;

        case "0x0304":
          tlsVersions.TLS13++;
          break;

      }

    }

    /* =========================
       SECURITY ANALYSIS
    ========================= */
    securityAnalyzer.setIPStats(ipStats);

    const threat = securityAnalyzer.detectSecurityThreat(packet);
    if (threat.severity !== "LOW") {
      threats.push(threat);
      io.emit("threat", threat);
    }

    /* =========================
       TRAFFIC ANALYSIS
    ========================= */
    trafficAnalyzer.analyzeTrafficPattern(packet);
    trafficAnalyzer.detectAnomalies(packet);

    /* =========================
       PROTOCOL ANALYSIS
    ========================= */
    let protocolDetail = {};

    if (packet.protocol.includes("TLS")) {
      protocolDetail = protocolAnalyzer.analyzeTLS(packet);
    } else if (packet.protocol.includes("HTTP")) {
      protocolDetail = protocolAnalyzer.analyzeHTTP(packet);
    } else if (packet.protocol.includes("SSH")) {
      protocolDetail = protocolAnalyzer.analyzeSSH(packet);
    } else if (packet.protocol.includes("DNS")) {
      protocolDetail = protocolAnalyzer.analyzeDNS(packet);
    }

    const protocolRisk = getProtocolRisk(packet.protocol, packet);

    /* =========================
       IP INTELLIGENCE
    ========================= */
    const ipInfo = ipIntelligence.analyzeIP(packet.src);

    io.emit("packet", {
      ...packet,
      protocolDetail,
      ipInfo,
      threat: threat.severity !== "LOW" ? threat : null
    });

    io.emit("stats", stats);
    io.emit("tlsVersions", tlsVersions);
    io.emit("vpnStats", vpnStats);
    io.emit("protocolRisk", protocolRisk);
    io.emit("sessionAnalysis", analyzeSession(packet));
    io.emit("tlsAnalysis", tlsDeepAnalysis(packet));

  });
});

let sessionMap = {};

function analyzeSession(packet) {

  const key = packet.src;

  if (!sessionMap[key]) {
    sessionMap[key] = {
      firstSeen: Date.now(),
      packets: 0,
      suspicious: false
    };
  }

  sessionMap[key].packets++;

  if (sessionMap[key].packets > 300) {
    sessionMap[key].suspicious = true;
  }

  return {
    ip: key,
    sessionTime: Date.now() - sessionMap[key].firstSeen,
    packets: sessionMap[key].packets,
    risk: sessionMap[key].suspicious ? "HIGH" : "LOW"
  };
}


function tlsDeepAnalysis(packet) {

  let risk = 0;

  if (!packet.tlsVersion) risk += 50;

  if (packet.tlsVersion === "0x0301") risk += 40; // TLS 1.0
  if (packet.tlsVersion === "0x0302") risk += 30; // TLS 1.1
  if (packet.tlsVersion === "0x0303") risk += 10; // TLS 1.2

  if (packet.cipherSuite?.includes("NULL")) risk += 40;

  return {
    tlsVersion: packet.tlsVersion,
    cipher: packet.cipherSuite,
    riskScore: risk,
    secure: risk < 30
  };
}


function detectVPN(packet) {

  const suspiciousPorts = [1194, 51820, 500, 4500];

  if (suspiciousPorts.includes(Number(packet.dstPort))) {
    return true;
  }

  if (packet.protocol.includes("UDP") && packet.size > 1200) {
    return true;
  }

  return false;
}

function protocolScore(packet) {

  const proto = (packet.protocol || "").toUpperCase();

  if (!proto) return 50;

  if (proto.includes("TLS")) return 90;
  if (proto.includes("SSH")) return 95;
  if (proto.includes("HTTPS")) return 85;
  if (proto.includes("HTTP")) return 40;
  if (proto.includes("FTP")) return 30;
  if (proto.includes("DNS")) return 60;
  if (proto.includes("TCP")) return 55;
  if (proto.includes("UDP")) return 55;

  return 50;
}

function calculateSecurityScore() {

  let score = 100;

  score -= stats.HTTP * 0.05;
  score -= stats.FTP * 0.1;

  score += stats.TLS * 0.02;
  score += stats.SSH * 0.02;

  return Math.max(0, Math.min(100, Math.round(score)));
}

setInterval(() => {

  io.emit(
    "securityScore",
    calculateSecurityScore()
  );

}, 1000);

function calculateTLSSecurity(packet) {

  let score = 100;

  if (!packet.tlsVersion) return 50;

  if (packet.tlsVersion === "0x0301") score -= 40; // TLS 1.0
  if (packet.tlsVersion === "0x0302") score -= 25; // TLS 1.1
  if (packet.tlsVersion === "0x0303") score -= 10; // TLS 1.2
  if (packet.tlsVersion === "0x0304") score += 10; // TLS 1.3

  if (packet.cipherSuite && packet.cipherSuite.includes("NULL")) {
    score -= 30;
  }

  return Math.max(0, Math.min(100, score));
}

setInterval(() => {

  io.emit("tlsScore", Math.round(tlsScoreSum / (tlsCount || 1)));

  io.emit("remoteModel", {
    tlsSecurity: Math.round(tlsScoreSum / (tlsCount || 1)),
    protocolSecurity: Math.round(protoSum / (protoCount || 1)),
    vpnDetected: vpnStats,
    sshThreats: Object.keys(sshAttempts).length
  });

}, 1000);

function getProtocolRisk(proto, packet = {}) {

  let score = 50; // default medium

  if (proto.includes("TLS")) {
    score = packet.tlsVersion === "0x0304" ? 10 : 30;
  }

  if (proto.includes("SSH")) {
    score = 15;
  }

  if (proto.includes("HTTPS")) {
    score = 20;
  }

  if (proto.includes("HTTP")) {
    score = 80;
  }

  if (proto.includes("FTP")) {
    score = 90;
  }

  if (proto.includes("DNS")) {
    score = 60;
  }

  return {
    protocol: proto,
    riskScore: score,
    level:
      score < 30 ? "LOW" :
        score < 70 ? "MEDIUM" : "HIGH"
  };
}

setInterval(() => {

  const avg = Math.round(protoSum / (protoCount || 1));

  io.emit("protocolScore", avg);

}, 1000);
/* =========================
   PPS
========================= */
let currentPPS = 0;

setInterval(() => {

  currentPPS = packetCount;

  io.emit("pps", currentPPS);

  packetCount = 0;

}, 1000);

/* =========================
   TOP IPs
========================= */
setInterval(() => {
  io.emit("topIPs", ipStats);
}, 2000);

/* =========================
   THREATS FEED
========================= */
setInterval(() => {
  io.emit("threats", threats.slice(-50));
}, 3000);

server.listen(5000, () => {
  console.log("🔥 SOC Analyzer running: http://localhost:3000");
});
