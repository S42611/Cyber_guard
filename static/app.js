async function runUpload(){
  const f = $("csvFile").files[0];

  if (!f) {
    $("message").className = "message error";
    $("message").textContent = "Please choose a CSV file first.";
    return;
  }

  const form = new FormData();
  form.append("file", f);

  $("message").className = "message";
  $("message").textContent = "Analysing CSV...";

  try {
    const r = await fetch("/api/analyse", {
      method: "POST",
      body: form
    });

    const text = await r.text();
    let d;

    try {
      d = JSON.parse(text);
    } catch {
      throw new Error("Flask backend is not responding.");
    }

    if (!r.ok) throw new Error(d.error || "Analysis failed");

    render(d);
    $("message").textContent =
      `Analysis complete: ${d.total} valid events processed.`;

  } catch(e) {
    $("message").className = "message error";
    $("message").textContent = e.message;
  }
}
