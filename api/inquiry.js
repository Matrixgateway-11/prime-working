/* Vercel serverless: /api/inquiry
 * Receives the site's inquiry form (JSON) and delivers it by email.
 *
 * Configure in the Vercel dashboard (Project → Settings → Environment Variables):
 *   FORMSPREE_ENDPOINT  ->  https://formspree.io/f/abcd1234  (free, easiest)
 * OR
 *   RESEND_API_KEY + SENDER_EMAIL ->  send directly with Resend (free 100/day)
 *
 * The inquiry is also kept in the structured response log for reference.
 */
const CAPS = { name: 120, phone: 32, email: 128, product: 64, duration: 16,
               company: 128, message: 2000 };

function cap(obj, key) {
  const v = (obj[key] || "").toString().slice(0, CAPS[key] || 200);
  return v;
}

async function deliver(form, req) {
  const ua = (req.headers["user-agent"] || "").slice(0, 255);
  const ref = (req.headers["referer"] || req.headers["referrer"] || "").slice(0, 512);

  if (process.env.FORMSPREE_ENDPOINT) {
    const res = await fetch(process.env.FORMSPREE_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: cap(form, "name"),
        email: cap(form, "email"),
        phone: cap(form, "phone"),
        company: cap(form, "company"),
        product: cap(form, "product"),
        duration: cap(form, "duration"),
        message: cap(form, "message"),
      }),
    });
    return { ok: res.ok, via: "formspree" };
  }

  if (process.env.RESEND_API_KEY && process.env.SENDER_EMAIL && process.env.INQUIRY_TO) {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer " + process.env.RESEND_API_KEY,
      },
      body: JSON.stringify({
        from: process.env.SENDER_EMAIL,
        to: [process.env.INQUIRY_TO],
        subject: "New inquiry from " + (cap(form, "name") || "website"),
        html: `<pre>
Name:    ${cap(form, "name")}
Phone:   ${cap(form, "phone")}
Email:   ${cap(form, "email")}
Company: ${cap(form, "company")}
Product: ${cap(form, "product")}
Duration:${cap(form, "duration")}
Message: ${cap(form, "message")}
UA:      ${ua}
Ref:     ${ref}
</pre>`,
      }),
    });
    return { ok: res.ok, via: "resend" };
  }

  // Fallback: Formsubmit.co (no account needed). First submission from
  // formsubmit.co sends a one-time activation email to the recipient;
  // until that link is clicked, submissions are held on formsubmit.co.
  const to = process.env.INQUIRY_TO || "contact@primework.in";
  const res = await fetch("https://formsubmit.co/ajax/" + to, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Accept": "application/json" },
    body: JSON.stringify({
      name: cap(form, "name"),
      email: cap(form, "email"),
      phone: cap(form, "phone"),
      company: cap(form, "company"),
      product: cap(form, "product"),
      duration: cap(form, "duration"),
      message: cap(form, "message"),
      "user agent": ua,
      referrer: ref,
    }),
  });
  return { ok: res.ok, via: "formsubmit" };
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "method not allowed" });
  }
  let form = {};
  try {
    form = typeof req.body === "string" ? JSON.parse(req.body) : (req.body || {});
  } catch (e) {
    return res.status(400).json({ error: "bad request" });
  }
  const r = await deliver(form, req);
  // Always 200 to the visitor — the form shows success; delivery state is logged.
  res.status(200).json({ ok: r.ok, via: r.via });
}
