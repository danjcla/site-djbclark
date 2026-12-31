"""Make the HyperKitty "latest" Download button cover the whole current month.

HyperKitty 1.3.12's thread list view (hyperkitty.views.mlist.archives) builds the
Download button for /archives/list/<list>/latest with
    start = date of the first archived email
    end   = today
but the export view treats "end" as exclusive (date < end), so messages from
today are left out, and the button's title says "This month". The month pages
use start = first day of the month and end = first day of the next month.

This middleware rewrites only that one link on the latest page so it uses the
same whole-month range as the month page. Archived messages are not touched.
"""

import calendar
import datetime
import re

LATEST_PATH_RE = re.compile(r"/archives/list/[^/]+/latest/?$")

# <a href="...export/<file>.mbox.gz?start=YYYY-MM-DD&end=YYYY-MM-DD" title="...">
# The title is translated by HyperKitty, so match only the export URL. The middleware
# runs only on the /latest page, which has just this one export link.
EXPORT_LINK_RE = re.compile(
    rb'(href="[^"]*/export/[^"?]*\.mbox\.gz\?start=\d{4}-\d{2}-\d{2}(?:&amp;|&)end=)'
    rb'\d{4}-\d{2}-\d{2}(")'
)


def month_bounds(today):
    start = today.replace(day=1)
    last = calendar.monthrange(today.year, today.month)[1]
    end = start + datetime.timedelta(days=last)
    return start, end


def rewrite(body, today):
    start, end = month_bounds(today)
    replacement_start = ("start=%s&" % start.isoformat()).encode()

    def repl(match):
        prefix = match.group(1)
        sep = b"&amp;" if b"&amp;" in prefix else b"&"
        head = prefix.split(b"start=")[0]
        return head + replacement_start.replace(b"&", sep) + b"end=" + end.isoformat().encode() + match.group(2)

    return EXPORT_LINK_RE.sub(repl, body)


class LatestExportMonthMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if request.method != "GET" or response.status_code != 200:
            return response
        if not LATEST_PATH_RE.search(getattr(request, "path_info", "") or ""):
            return response
        if "text/html" not in (response.get("Content-Type") or ""):
            return response
        if getattr(response, "streaming", False):
            return response
        body = response.content
        new_body = rewrite(body, datetime.datetime.now(datetime.timezone.utc).date())
        if new_body != body:
            response.content = new_body
            if response.has_header("Content-Length"):
                response["Content-Length"] = str(len(response.content))
        return response
