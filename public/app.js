const socket = io();
let currentFilter = "ALL";
const table = document.getElementById("packets");
const ppsElement = document.getElementById("pps");
const threatsDiv = document.getElementById("threats");
const topIpsDiv = document.getElementById("topIps");
const protocolAnalysisDiv = document.getElementById("protocolAnalysis");
const ipIntelDiv = document.getElementById("ipIntel");
const ctx = document.getElementById("chart").getContext("2d");

function setFilter(type) {
  currentFilter = type;
}

const chart = new Chart(ctx, {
  type: "bar",
  data: {
    labels: ["TLS", "HTTP", "HTTPS", "SSH", "DNS", "ICMP", "ARP", "FTP", "TCP", "UDP", "OTHER"],
    datasets: [{
      label: "Packets",
      data: Array(11).fill(0)
    }]
  },
});

console.log(chart);

socket.on("packet", (packet) => {

  if (packet.protocolDetail) {

    protocolAnalysisDiv.innerHTML = `
        <div class="analysis-card">
            <b>${packet.protocol}</b><br>
            ${JSON.stringify(packet.protocolDetail, null, 2)}
        </div>
    ` + protocolAnalysisDiv.innerHTML;

  }

  if(packet.ipInfo){

    ipIntelDiv.innerHTML=`
      <div class="analysis-card">
        <b>${packet.ipInfo.address}</b><br>
        ISP: ${packet.ipInfo.isp}<br>
        Reputation: ${packet.ipInfo.reputation}<br>
        Threat Level: ${packet.ipInfo.threatLevel.level}
      </div>
    ` + ipIntelDiv.innerHTML;

}

  const protocol = (packet.protocol || "").toUpperCase();
  // 🔥 FILTER LOGIC
  if (currentFilter !== "ALL" && !protocol.includes(currentFilter)) {
    return;
  }

  const row = document.createElement("tr");

  row.innerHTML = `
    <td>${packet.time}</td>
    <td>${packet.src}</td>
    <td>${packet.dst}</td>
    <td>${packet.protocol}</td>
  `;

  table.prepend(row);

  if (table.children.length > 100) {
    table.removeChild(table.lastChild);
  }

});

function setFilter(type) {
  currentFilter = type;

  document.querySelectorAll(".filters button").forEach(btn => {
    btn.style.background = "#222";
  });

  event.target.style.background = "#0f62fe";
}

socket.on("stats", (stats) => {

  document.getElementById("tls").innerText = stats.TLS || 0;
  document.getElementById("ssh").innerText = stats.SSH || 0;
  document.getElementById("http").innerText = stats.HTTP || 0;
  document.getElementById("https").innerText = stats.HTTPS || 0;
  document.getElementById("dns").innerText = stats.DNS || 0;
  document.getElementById("icmp").innerText = stats.ICMP || 0;
  document.getElementById("arp").innerText = stats.ARP || 0;
  document.getElementById("ftp").innerText = stats.FTP || 0;
  document.getElementById("tcp").innerText = stats.TCP || 0;
  document.getElementById("udp").innerText = stats.UDP || 0;
  document.getElementById("other").innerText = stats.OTHER || 0;

  chart.data.datasets[0].data = [
    stats.TLS || 0,
    stats.HTTP || 0,
    stats.HTTPS || 0,
    stats.SSH || 0,
    stats.DNS || 0,
    stats.ICMP || 0,
    stats.ARP || 0,
    stats.FTP || 0,
    stats.TCP || 0,
    stats.UDP || 0,
    stats.OTHER || 0
  ];

  chart.update();
});

socket.on("pps",(pps)=>{

  if(pps > 0){
     ppsElement.innerText = pps;
  }

});

socket.on("tlsVersions",(data)=>{
  console.log(data);
  document.getElementById("tlsVersions").innerHTML=`
    TLS 1.0 : ${data.TLS10}<br>
    TLS 1.1 : ${data.TLS11}<br>
    TLS 1.2 : ${data.TLS12}<br>
    TLS 1.3 : ${data.TLS13}
  `;

 });

 socket.on("vpnStats",(data)=>{

  document.getElementById("vpnStats").innerHTML=`
    OpenVPN : ${data.OpenVPN}<br>
    WireGuard : ${data.WireGuard}<br>
    IPsec : ${data.IPsec}
  `;

 });

 socket.on("securityScore",(score)=>{

  document.getElementById("securityScore")
    .innerText = score + "/100";

 });

 /* TLS SCORE */
socket.on("tlsScore", (v) => {
  document.getElementById("tlsScore").innerText = v;
});

socket.on("protocolRisk", (data) => {
  document.getElementById("protocolRisk").innerHTML = `
    <b>${data.protocol}</b><br>
    Risk: ${data.riskScore}<br>
    Level: ${data.level}
  `;
});

socket.on("sessionAnalysis", (data) => {
  document.getElementById("sessionAnalysis").innerHTML = `
    IP: ${data.ip}<br>
    Packets: ${data.packets}<br>
    Risk: ${data.risk}
  `;
});

socket.on("tlsAnalysis", (data) => {
  document.getElementById("tlsAnalysis").innerHTML = `
    TLS: ${data.tlsVersion}<br>
    Cipher: ${data.cipher}<br>
    Risk: ${data.riskScore}<br>
    Secure: ${data.secure}
  `;
});


socket.on("threats", (list) => {

  threatsDiv.innerHTML = "";

  list.reverse().forEach(t => {

    const div = document.createElement("div");

    div.className = "threat";

    div.innerHTML = `
          <b>${t.type}</b><br>
          Severity: ${t.severity}<br>
          ${t.source}
      `;

    threatsDiv.appendChild(div);

  });

});

socket.on("topIPs", (ips) => {

  topIpsDiv.innerHTML = "";

  Object.entries(ips)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .forEach(([ip, count]) => {

      const div = document.createElement("div");

      div.className = "ip-card";

      div.innerHTML = `
        ${ip}
        <b>${count}</b>
      `;

      topIpsDiv.appendChild(div);

    });

});
