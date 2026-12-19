"""Optional: an executive summary written by an LLM.

Only control IDs, statuses and summaries are sent - never the raw evidence
(usernames, IP addresses), so no log data leaves your network.
"""

PROMPT = """You are a cybersecurity compliance analyst in Saudi Arabia. Below are automated results of an
assessment against the NCA Telework Cybersecurity Controls (TCC). Write a short executive summary for
management: overall posture, the most important gaps, and the top 3 prioritised actions. Only use the facts
given; do not invent findings. Plain text, under 250 words.

Overall score: {score} ({label})
{lines}"""


def generate(assessment, api_key, model):
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY is not set in .env")
    from openai import OpenAI  # imported here so the package is only needed if you use this feature

    lines = "\n".join(f"- TCC {r['control_id']} {r['title']}: {r['status']} - {r['summary']}"
                      for r in assessment["results"])
    score = f"{assessment['score']}%" if assessment["score"] is not None else "n/a"
    response = OpenAI(api_key=api_key).chat.completions.create(
        model=model,
        temperature=0.3,
        messages=[{"role": "user", "content": PROMPT.format(score=score, label=assessment["score_label"],
                                                             lines=lines)}],
    )
    return response.choices[0].message.content.strip()
