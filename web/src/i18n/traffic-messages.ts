// Fixed text of the traffic page; recorded requests and responses are kept unchanged.
export const trafficMessages = {
  "traffic.waf.block": "block",
  "traffic.waf.challenge": "challenge",
  "traffic.waf.rate_limit": "rate limit",
  "traffic.waf.tooltip":
    "A web application firewall answered this request ({{vendor}}, {{action}}, confidence {{percent}}%). The status is the firewall's, not the application's.",
  "traffic.waf.title": "A web application firewall answered this request",
  "traffic.waf.explain":
    "The response is the firewall's page, not the application's. It does not show that the application rejected the input, and it does not show that the application is safe.",
  "traffic.waf.confidence": "confidence {{percent}}%",
  "traffic.waf.signals": "Recognised by",
} satisfies Record<string, string>;
