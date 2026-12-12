import { qrPayloadKind } from "../qr/payload.ts";
import { clearJob } from "./recruitment.ts";
import { analyzeMessage } from "../message/index.ts";
import { analyzeUrl } from "../engine/index.ts";
import { renderLinkResult } from "./link-result.ts";
import { dimensions, MAX_IMAGE_BYTES } from "../qr/image.ts";
const message = document.querySelector<HTMLTextAreaElement>("#message-text")!;
const messageOutput = document.querySelector<HTMLElement>("#message-result")!;
const qrOutput = document.querySelector<HTMLElement>("#qr-result")!;
const qrProgress = document.querySelector<HTMLElement>("#qr-progress")!;
const qrInput = document.querySelector<HTMLInputElement>("#qr-file")!;
let qrWorker: Worker | undefined;
let qrRun = 0;
let qrTimer: ReturnType<typeof setTimeout> | undefined;
function text(parent: HTMLElement, value: string) {
  const p = document.createElement("p");
  p.textContent = value;
  parent.append(p);
}
function handoff(parent: HTMLElement, candidate: string) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "Use in URL scanner";
  button.addEventListener("click", () => {
    button.dispatchEvent(
      new CustomEvent("phishguard-address", {
        bubbles: true,
        detail: candidate,
      }),
    );
  });
  parent.append(button);
}
function clearMessage() {
  message.value = "";
  messageOutput.replaceChildren();
}
function stopQr() {
  qrRun++;
  clearTimeout(qrTimer);
  qrWorker?.terminate();
  qrWorker = undefined;
  qrProgress.hidden = true;
}
function clearQr() {
  stopQr();
  qrInput.value = "";
  qrOutput.replaceChildren();
}
document.querySelector("#message-form")!.addEventListener("submit", (event) => {
  event.preventDefault();
  const result = analyzeMessage(message.value);
  messageOutput.replaceChildren();
  messageOutput.dataset.hasWarning = String(
    result.indicators.some(
      (cue) =>
        cue.code === "secret-request" || cue.code === "urgent-payment-request",
    ) ||
      result.urls.some(
        ({ scan }) =>
          scan.verdict === "high-risk-indicators" ||
          scan.verdict === "suspicious-indicators",
      ),
  );
  const title = document.createElement("h2");
  title.textContent = "Message findings";
  messageOutput.append(title);
  text(messageOutput, result.summary);
  if (result.status === "invalid") return;
  const cues = document.createElement("ul");
  cues.className = "finding-list";
  for (const cue of result.indicators) {
    const item = document.createElement("li");
    item.textContent = cue.explanation;
    cues.append(item);
  }
  if (cues.childElementCount) messageOutput.append(cues);
  if (result.language === "unsupported-or-mixed")
    text(
      messageOutput,
      "Language coverage is limited. Only selected Hindi and Hinglish request forms are checked, and other cues may be missed.",
    );
  if (result.urls.length) {
    const heading = document.createElement("h2");
    heading.textContent = "Embedded URL findings";
    messageOutput.append(heading);
  }
  for (const { candidate, scan } of result.urls) {
    const row = document.createElement("section");
    row.className = "link-result";
    messageOutput.append(row);
    renderLinkResult(row, scan);
    if (scan.input === "valid") handoff(row, candidate);
  }
  if (result.truncatedLinks)
    text(messageOutput, "Some links exceeded the eight-link or length limit.");
});
document.querySelector("#message-clear")!.addEventListener("click", () => {
  clearMessage();
  message.focus();
});
message.addEventListener("input", () => {
  messageOutput.replaceChildren();
});
async function scanImage(file: File) {
  clearQr();
  const run = qrRun;
  if (
    file.size > MAX_IMAGE_BYTES ||
    !["image/png", "image/jpeg"].includes(file.type)
  ) {
    text(qrOutput, "Choose a PNG or JPEG up to 2 MB.");
    return;
  }
  qrProgress.hidden = false;
  let imageValidated = false;
  try {
    const data = await file.arrayBuffer();
    dimensions(new Uint8Array(data));
    imageValidated = true;
    if (run !== qrRun) return;
    qrWorker = new Worker(new URL("../qr/worker.ts", import.meta.url), {
      type: "module",
    });
    qrTimer = setTimeout(() => {
      if (run === qrRun) {
        stopQr();
        qrOutput.textContent =
          "Decoding timed out. Try a smaller, clearer image.";
      }
    }, 4000);
    qrWorker.addEventListener(
      "message",
      (event: MessageEvent<{ payloads?: string[]; error?: string }>) => {
        if (run !== qrRun) return;
        stopQr();
        qrOutput.replaceChildren();
        const payloads = event.data.payloads;
        if (!payloads?.length) {
          text(
            qrOutput,
            event.data.error ?? "No supported QR payload was decoded.",
          );
          return;
        }
        let webFound = false;
        for (const payload of payloads) {
          const kind = qrPayloadKind(payload);
          const row = document.createElement("section");
          row.className = "link-result";
          qrOutput.append(row);
          text(row, kind.label);
          if (!kind.web) {
            text(row, "Contents hidden. No action was taken.");
            continue;
          }
          webFound = true;
          const result = analyzeUrl(payload);
          renderLinkResult(row, result);
          if (result.input === "valid") handoff(row, payload);
        }
        if (webFound)
          text(
            qrOutput,
            "The result shows hostnames. Verify unfamiliar destinations before opening them.",
          );
      },
    );
    qrWorker.addEventListener("error", () => {
      if (run !== qrRun) return;
      stopQr();
      qrOutput.textContent = "Local QR decoder unavailable.";
    });
    qrWorker.postMessage(data, [data]);
  } catch {
    if (run === qrRun) {
      stopQr();
      qrOutput.textContent = imageValidated
        ? "Local QR decoder unavailable."
        : "The image is malformed, unsupported, or exceeds the size limits. Choose a supported PNG or JPEG.";
    }
  }
}
qrInput.addEventListener("change", () => {
  const file = qrInput.files?.[0];
  if (file) void scanImage(file);
});
document.querySelector("#qr-clear")!.addEventListener("click", clearQr);
const drop = document.querySelector<HTMLElement>("#qr-drop")!;
drop.addEventListener("dragover", (event) => {
  event.preventDefault();
});
drop.addEventListener("drop", (event) => {
  event.preventDefault();
  const file = event.dataTransfer?.files[0];
  if (file) void scanImage(file);
});
export function clearTools() {
  clearMessage();
  clearQr();
  clearJob();
}
