---
name: Feature request / new check
about: Suggest a leak pattern or misconfiguration ai-proxy-doctor should catch
labels: enhancement
---

**The footgun**

What goes wrong in a real config, and what is the user-visible symptom
(DNS leak, broken split routing, exposed API, ...)?

**Example fragment (redacted)**

```json
{
}
```

**Suggested severity**

error / warn / info — and why. Remember: `error` is reserved for leaks,
dangling references, and exposed control surfaces.

**How would a user fix it?**

The concrete config change the hint should recommend.
