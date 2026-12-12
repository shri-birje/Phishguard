export const MAX_IMAGE_BYTES = 2_000_000;
export const MAX_PIXELS = 4_000_000;
export function dimensions(data: Uint8Array): {
  width: number;
  height: number;
  type: "image/png" | "image/jpeg";
} {
  if (data.length < 24 || data.length > MAX_IMAGE_BYTES)
    throw Error("Image size outside limits");
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let width = 0,
    height = 0,
    type: "image/png" | "image/jpeg";
  if (
    data[0] === 137 &&
    data[1] === 80 &&
    data[2] === 78 &&
    data[3] === 71 &&
    data[4] === 13 &&
    data[5] === 10 &&
    data[6] === 26 &&
    data[7] === 10 &&
    view.getUint32(8) === 13 &&
    view.getUint32(12) === 0x49484452
  ) {
    width = view.getUint32(16);
    height = view.getUint32(20);
    type = "image/png";
  } else if (data[0] === 255 && data[1] === 216) {
    type = "image/jpeg";
    let at = 2;
    while (at + 3 < data.length) {
      if (data[at++] !== 255) throw Error("Malformed image");
      while (data[at] === 255) at++;
      const marker = data[at++]!;
      if (marker === 217 || marker === 218) break;
      const size = view.getUint16(at);
      if (size < 2 || at + size > data.length) throw Error("Malformed image");
      if ([192, 193, 194].includes(marker)) {
        if (size < 8) throw Error("Malformed dimensions");
        height = view.getUint16(at + 3);
        width = view.getUint16(at + 5);
        break;
      }
      at += size;
    }
  } else throw Error("Only PNG and JPEG images are supported");
  if (
    !width ||
    !height ||
    width > 2048 ||
    height > 2048 ||
    width * height > MAX_PIXELS
  )
    throw Error("Image dimensions outside limits");
  return { width, height, type };
}
