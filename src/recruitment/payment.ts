// Amount + transfer + offer/appointment dependency. Each must occur in the same bounded clause.
const amount =
  /(?:₹|\b(?:inr|rs\.?)\s*)\s*[\p{N},]+|[\p{N},]+\s*(?:rupees?|rupay[ae]|रुपये|रुपए|रुपएँ|रुपया)|\b(?:ek|do|teen|char|chaar|panch|paanch|das|pandrah|bees|sau|hazaar|hazar)\s+(?:(?:sau|hazaar|hazar)\s+)?rupay[ae]\b|(?:एक|दो|तीन|चार|पाँच|पांच|दस|पंद्रह|बीस|सौ|हज़ार|हजार)\s+(?:(?:सौ|हज़ार|हजार)\s+)?(?:रुपये|रुपए|रुपया)/iu;
const milestone =
  /\b(?:to (?:receive|obtain|release|collect)|before (?:we |you )?(?:receive|issue|release|collect|send)|(?:offer|appointment|joining|employment) letter.{0,36}(?:se pehle|ke liye|milne se pehle|release hone se pehle))\b|(?:नियुक्ति|ऑफर|जॉइनिंग)\s*पत्र.{0,40}(?:से पहले|के लिए)/iu;
const letter =
  /\b(?:offer|appointment|joining|employment) letter\b|(?:नियुक्ति|ऑफर|जॉइनिंग)\s*पत्र/iu;
const transfer =
  /^(?:pay|send|transfer|remit|deposit|bhej(?:na|ne|o|e)?|dena|dene|भेजें|भेजना|भेजने|भेजो|देना|देने|दें|जमा|भुगतान)$/iu;

export function paymentBeforeLetter(clause: string, action: string) {
  return (
    transfer.test(action) &&
    letter.test(clause) &&
    milestone.test(clause) &&
    amount.test(clause)
  );
}
