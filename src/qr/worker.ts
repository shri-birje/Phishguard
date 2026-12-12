/* eslint-disable unicorn/require-post-message-target-origin -- Dedicated worker messages have no targetOrigin parameter. */
import { decodeQRBatch } from "qr/decode.js";
import { dimensions } from "./image.ts";
self.addEventListener("message", async (event: MessageEvent<ArrayBuffer>) => {
  let bitmap: ImageBitmap | undefined;
  try {
    const bytes = new Uint8Array(event.data),
      size = dimensions(bytes);
    bitmap = await createImageBitmap(
      new Blob([event.data], { type: size.type }),
      { imageOrientation: "none" },
    );
    if (bitmap.width !== size.width || bitmap.height !== size.height)
      throw Error();
    const canvas = new OffscreenCanvas(size.width, size.height),
      context = canvas.getContext("2d");
    if (!context) throw Error();
    context.drawImage(bitmap, 0, 0);
    const pixels = context.getImageData(0, 0, size.width, size.height);
    const [decoded] = await decodeQRBatch([pixels], {
      effort: 2,
      timeLimit: 100,
      maxSize: { width: size.width, height: size.height },
    });
    const payloads = [
      ...new Set(
        (decoded ?? []).filter(
          (value): value is string =>
            typeof value === "string" && value.length <= 2048,
        ),
      ),
    ].slice(0, 4);
    pixels.data.fill(0);
    canvas.width = 1;
    canvas.height = 1;
    self.postMessage({ payloads });
  } catch {
    self.postMessage({
      error: "The image could not be decoded within the supported limits.",
    });
  } finally {
    bitmap?.close();
  }
});
