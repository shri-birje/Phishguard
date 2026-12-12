const categories = [
  [
    /^upi:\/\/pay(?:[/?#]|$)|^(?:payto|bitcoin|lightning):/iu,
    "Payment instructions",
  ],
  [/^(?:begin:vcard|mecard:)/iu, "Contact details"],
  [/^wifi:/iu, "Wi-Fi configuration"],
  [/^otpauth(?:-migration)?:/iu, "Authentication setup"],
  [/^(?:mailto|tel|sms|smsto|mms):/iu, "Communication action"],
  [
    /^[a-z][a-z0-9+.-]*:\/\/|^(?:javascript|data|file|intent|geo):/iu,
    "Unsupported action",
  ],
] as const;

export function qrPayloadKind(payload: string) {
  if (/^https?:\/\//iu.test(payload))
    return { web: true, label: "Decoded web address" };
  const value = payload.trimStart();
  return {
    web: false,
    label:
      categories.find(([pattern]) => pattern.test(value))?.[1] ??
      "Text payload",
  };
}
