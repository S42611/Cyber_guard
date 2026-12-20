
let currentResults = [];
let charts = {};
const $ = id => document.getElementById(id);
const colors = {purple:"#9475ff",cyan:"#62d9f4",red:"#ff718b",orange:"#ffb86b",green:"#60ddb2"};
function chart(id, type, labels, datasets, extra={}) {
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart($(id), {type, data:{labels,datasets}, options:{responsive:true, maintainAspectRatio:false,
    plugins:{legend:{labels:{color:"#aeb3d0",boxWidth:9,font:{size:9}}}},
    scales:type==="doughnut"?{}:{x:{ticks:{color:"#858cab",font:{size:8}},grid:{color:"#ffffff0a"}},y:{beginAtZero:true,ticks:{color:"#858cab",font:{size:8}},grid:{color:"#ffffff0a"}}}, ...extra}});
}
function render(data){
  currentResults=data.results||[];
  $("total").textContent=data.total; $("success").textContent=data.successful;
  $("failed").textContent=data.failed; $("suspicious").textContent=data.suspicious;
  $("highMeta").textContent=`High-risk: ${data.high_risk}`;
  $("alertCount").textContent=`${data.recent_alerts.length} ALERTS`;
  const rows=data.recent_alerts.map(x=>`<tr><td>${escapeHtml(x.timestamp)}</td><td>${escapeHtml(x.username)}</td><td>${escapeHtml(x.ip_address)}</td><td>${escapeHtml(x.location)}</td><td><span class="risk ${x.risk_level.toLowerCase().replace(" ","-")}">${x.risk_level}</span></td><td class="score">${x.risk_score}/100</td><td class="reason">${x.reasons.map(escapeHtml).join("<br>")}</td></tr>`).join("");
  $("alertsBody").innerHTML=rows||'<tr><td colspan="7" class="empty">No suspicious events found in this dataset.</td></tr>';
  const labels=currentResults.map((_,i)=>`#${i+1}`);
  chart("activityChart","line",labels,[{label:"Login attempts",data:labels.map(()=>1),borderColor:colors.purple,backgroundColor:"#9475ff22",fill:true,tension:.25,pointRadius:1}]);
  chart("outcomeChart","doughnut",["Successful","Failed"],[{data:[data.successful,data.failed],backgroundColor:[colors.green,colors.red],borderWidth:0}]);
  chart("riskChart","doughnut",["Normal","Suspicious","High risk"],[{data:[data.risk_distribution.Normal,data.risk_distribution.Suspicious,data.risk_distribution["High risk"]],backgroundColor:[colors.green,colors.orange,colors.red],borderWidth:0}]);
  chart("hourChart","bar",Array.from({length:24},(_,i)=>String(i).padStart(2,"0")), [{label:"Events",data:data.hourly,backgroundColor:colors.cyan,borderRadius:4}]);
}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
async function loadDemo(){
  $("message").className="message"; $("message").textContent="Analysing built-in synthetic dataset…";
  try{const r=await fetch("/api/sample");const d=await r.json();if(!r.ok)throw Error(d.error);render(d);$("message").textContent=`Analysis complete: ${d.total} events processed.`;}
  catch(e){$("message").className="message error";$("message").textContent=e.message;}
}
async function runUpload(){
  const f=$("csvFile").files[0]; if(!f){$("message").className="message error";$("message").textContent="Please choose a CSV file first.";return;}
  const form=new FormData();form.append("file",f);$("message").className="message";$("message").textContent="Validating and analysing CSV…";
  try{const r=await fetch("/api/analyse",{method:"POST",body:form});const d=await r.json();if(!r.ok)throw Error(d.error);render(d);$("message").textContent=`Analysis complete: ${d.total} valid events processed.`;}
  catch(e){$("message").className="message error";$("message").textContent=e.message;}
}
async function exportReport(){
  if(!currentResults.length){$("message").className="message error";$("message").textContent="Run an analysis before exporting.";return;}
  const r=await fetch("/api/report",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({results:currentResults})});
  if(!r.ok){const d=await r.json();$("message").textContent=d.error||"Export failed.";return;}
  const blob=await r.blob(),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="cyberguard_security_report.csv";a.click();URL.revokeObjectURL(url);
}
$("demoBtn").addEventListener("click",loadDemo);$("runBtn").addEventListener("click",runUpload);$("exportBtn").addEventListener("click",exportReport);
$("csvFile").addEventListener("change",e=>$("fileName").textContent=e.target.files[0]?.name||"Choose CSV file");
loadDemo();
