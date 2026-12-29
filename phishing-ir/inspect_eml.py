"""Extract a small evidence summary from an EML without opening links or attachments."""
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from pathlib import Path

URL = re.compile(r"https?://[^\s<>\x22\x27]+", re.I)

def defang(url):
    return re.sub(r"^http", "hxxp", url, flags=re.I).replace(".", "[.]")

def inspect(raw):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    links, attachments = set(), []
    for part in msg.walk():
        filename = part.get_filename()
        if part.get_content_disposition() == "attachment" or filename:
            attachments.append(filename or "(unnamed attachment)")
        elif part.get_content_type() == "text/plain":
            body = part.get_content()
            if isinstance(body, str):
                links.update(defang(u.rstrip(".,);")) for u in URL.findall(body))
    return {
        "from": str(msg.get("From", "")), "reply_to": str(msg.get("Reply-To", "")),
        "subject": str(msg.get("Subject", "")),
        "authentication_results": [str(h) for h in msg.get_all("Authentication-Results", [])],
        "defanged_links": sorted(links), "attachment_names": attachments,
        "warning": "Headers and indicators are untrusted evidence; no links were fetched or attachments opened.",
    }

if __name__ == "__main__":
    print(json.dumps(inspect(Path(sys.argv[1]).read_bytes()), indent=2))
