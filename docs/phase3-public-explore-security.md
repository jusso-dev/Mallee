# Public Explore Security Checklist

- Public explore is disabled unless `organisations.settings.public_explore` is `true`.
- Public component responses include component metadata, aggregate counts, CVE ids, and public references only.
- Public component responses do not select or render project names, version labels, users, analysts, VEX details, policy names, or finding analysis notes.
- `/api/public/component` is unauthenticated but IP rate-limited. The threshold is configurable with `PUBLIC_API_RATE_LIMIT`.
- `/explore/[query]` uses the same public aggregation helper as the API route.
