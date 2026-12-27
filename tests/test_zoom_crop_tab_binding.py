"""A browser_zoom_screenshot crop_id belongs to the tab (and page) it was taken on.

Before, remap_crop_coordinates ignored the tab: a crop taken on tab A remapped a click on tab B.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from hub.config import HubConfig
from hub.server import HubState
from hub.tool_dispatcher import invoke_browser_tool, register_zoom_crop, remap_crop_coordinates

pytestmark = pytest.mark.unit


def _state(tmp_path: Path) -> HubState:
    return HubState(HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run"))


def _crop(state: HubState, tab_id: int | None, url: str | None) -> tuple[str, dict[str, Any]]:
    res: dict[str, Any] = {"region_normalized_1000": {"x0": 500, "y0": 500, "x1": 1000, "y1": 1000}}
    if url is None:
        register_zoom_crop(state, res, tab_id)
    else:
        register_zoom_crop(state, res, tab_id, url)
    return res["crop_id"], res


def test_crop_id_is_refused_on_another_tab(tmp_path: Path) -> None:
    state = _state(tmp_path)
    cid, res = _crop(state, 11, None)
    assert res["crop_tab_id"] == 11
    assert "coordinate_mapping" not in res
    out, err = remap_crop_coordinates(state, {"crop_id": cid, "x": 500, "y": 500, "tab_id": 22})
    assert err is not None
    assert "taken on tab 11" in err and "targets tab 22" in err
    assert out.get("crop_id") == cid, "refused arguments are returned unchanged"


def test_crop_id_without_tab_id_is_sent_to_its_own_tab(tmp_path: Path) -> None:
    state = _state(tmp_path)
    state._active_tab_id = 22  # another tab is active now
    cid, _ = _crop(state, 11, None)
    out, err = remap_crop_coordinates(state, {"crop_id": cid, "x": 500, "y": 500, "tab_id": None})
    assert err is None
    assert out["tab_id"] == 11
    assert (out["x"], out["y"]) == (750.0, 750.0)
    assert out["coordinate_space"] == "normalized_1000"
    assert "crop_id" not in out
    out2, err2 = remap_crop_coordinates(state, {"crop_id": cid, "x": 0, "y": 1000, "tab_id": 11})
    assert err2 is None
    assert out2["tab_id"] == 11 and (out2["x"], out2["y"]) == (500.0, 1000.0)


def test_crop_id_is_refused_after_its_tab_moved_to_another_page(tmp_path: Path) -> None:
    state = _state(tmp_path)
    state._tab_urls[11] = "https://a.example/page"
    cid, _ = _crop(state, 11, "https://a.example/page")
    _, err = remap_crop_coordinates(state, {"crop_id": cid, "x": 1, "y": 1})
    assert err is None
    state._tab_urls[11] = "https://a.example/zzz-next-page"
    _, err = remap_crop_coordinates(state, {"crop_id": cid, "x": 1, "y": 1})
    assert err is not None and "stale" in err
    assert "zzz-next-page" not in err, "page URLs are page-controlled text and are not echoed"


def test_invoke_browser_tool_refuses_a_cross_tab_crop_before_reaching_the_extension(tmp_path: Path) -> None:
    state = _state(tmp_path)
    cid, _ = _crop(state, 11, None)
    for tool in ("browser_click_at", "browser_hover"):
        resp = asyncio.run(
            invoke_browser_tool(state, tool, {"crop_id": cid, "x": 500, "y": 500, "tab_id": 22})
        )
        assert resp["ok"] is False
        assert "taken on tab 11" in resp["error"]
