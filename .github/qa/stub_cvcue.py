"""A fake CV-CUE API over HTTP, backed by the app's demo data, for self-hosting QA."""
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from cvcue_roles.client import CvcueError
from cvcue_roles.mock import MockCvcue

mock = MockCvcue()


async def handle(request: Request) -> Response:
    path = "/" + request.path_params["p"]
    if path == "/session":
        r = JSONResponse({})
        if request.method == "POST":
            r.set_cookie("JSESSIONID", "stub")
        return r
    if path == "/_state":                                  # QA only: what CV-CUE holds now
        return JSONResponse({str(k): v for k, v in mock.roles.items()})
    if request.cookies.get("JSESSIONID") != "stub":
        return Response(status_code=401)
    fn = getattr(mock, request.method.lower())
    params = dict(request.query_params)
    try:
        if request.method in ("PUT", "POST"):
            out = await fn(path, params=params, json=await request.json())
        else:
            out = await fn(path, params=params)
    except CvcueError as exc:
        return Response(exc.body, status_code=exc.status)
    return JSONResponse(out)


app = Starlette(routes=[Route("/wifi/api/{p:path}", handle, methods=["GET", "PUT", "POST", "DELETE"])])

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=9000, log_level="warning")
