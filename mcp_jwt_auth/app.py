"""Sample MCP application ("team notes") protected by the middleware.

It is a plain JSON-RPC handler that receives the authenticated ``Principal``. Auth lives
entirely in the middleware, and the app only uses the principal for attribution.
"""

from __future__ import annotations

import itertools
import threading
from typing import Optional

from .validator import Principal

PROTOCOL_VERSION = "2025-06-18"

TOOLS = [
    {"name": "search_notes", "description": "Search notes by keyword",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}},
    {"name": "add_note", "description": "Create a note (requires notes:write)",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
    {"name": "delete_note", "description": "Delete a note (requires notes:admin)",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}}, "required": ["id"]}},
]


class NotesApp:
    def __init__(self):
        self._notes: dict[int, dict] = {1: {"id": 1, "text": "Welcome to the secured MCP server", "author": "system"}}
        self._ids = itertools.count(2)
        self._lock = threading.Lock()

    def __call__(self, msg: dict, principal: Principal) -> Optional[dict]:
        method, rid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        if rid is None or method is None:
            return None
        try:
            return {"jsonrpc": "2.0", "id": rid, "result": self._dispatch(method, params, principal)}
        except LookupError as e:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32002, "message": str(e)}}
        except NotImplementedError:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        except (KeyError, TypeError, ValueError) as e:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"Invalid params: {e}"}}

    def _dispatch(self, method: str, params: dict, who: Principal) -> dict:
        if method == "initialize":
            return {"protocolVersion": PROTOCOL_VERSION,
                    "serverInfo": {"name": "secured-notes", "version": "0.1.0"},
                    "capabilities": {"tools": {}, "resources": {}},
                    "instructions": f"Authenticated as {who.subject} with scopes: {' '.join(sorted(who.scopes))}"}
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": TOOLS}
        if method == "tools/call":
            return self._call_tool(params["name"], params.get("arguments") or {}, who)
        if method == "resources/list":
            with self._lock:
                return {"resources": [{"uri": f"note://{n}", "name": f"Note {n}", "mimeType": "text/plain"}
                                      for n in sorted(self._notes)]}
        if method == "resources/read":
            nid = int(str(params["uri"]).removeprefix("note://"))
            with self._lock:
                note = self._notes.get(nid)
            if not note:
                raise LookupError(f"Resource not found: {params['uri']}")
            return {"contents": [{"uri": params["uri"], "mimeType": "text/plain", "text": note["text"]}]}
        if method == "resources/write":
            nid = int(str(params["uri"]).removeprefix("note://"))
            with self._lock:
                if nid not in self._notes:
                    raise LookupError(f"Resource not found: {params['uri']}")
                self._notes[nid].update(text=str(params["text"]), author=who.subject)
            return {"uri": params["uri"]}
        raise NotImplementedError(method)

    def _call_tool(self, name: str, args: dict, who: Principal) -> dict:
        with self._lock:
            if name == "search_notes":
                q = str(args.get("query", "")).lower()
                hits = [n for n in self._notes.values() if q in n["text"].lower()]
                return {"content": [{"type": "text", "text": "\n".join(f"#{n['id']}: {n['text']}" for n in hits)
                                     or "no matches"}], "structuredContent": {"notes": hits}}
            if name == "add_note":
                nid = next(self._ids)
                self._notes[nid] = {"id": nid, "text": str(args["text"]), "author": who.subject}
                return {"content": [{"type": "text", "text": f"created note #{nid}"}],
                        "structuredContent": {"id": nid}}
            if name == "delete_note":
                if self._notes.pop(int(args["id"]), None) is None:
                    return {"content": [{"type": "text", "text": "no such note"}], "isError": True}
                return {"content": [{"type": "text", "text": f"deleted note #{args['id']}"}]}
        return {"content": [{"type": "text", "text": f"unknown tool {name}"}], "isError": True}
