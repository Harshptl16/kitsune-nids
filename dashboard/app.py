"""Live dashboard for the demo (owner: Vrajkumar).

Reads the SQLite store the detector writes and refreshes every second: a status
banner, key numbers, the anomaly-score timeline with the threshold and the alert
periods shaded, and the alert table. This is what the audience watches while the
attack runs.

    pip install streamlit pandas
    streamlit run dashboard/app.py -- --store data/live.sqlite

The detector must be writing to the same --store file (see docs/running.md).
Streamlit is an optional dependency, so this file is not imported by the tests;
the tested logic lives in dashboard/store_reader.py.
"""

from __future__ import annotations

import argparse
import sys
import time

import altair as alt
import pandas as pd
import streamlit as st

from dashboard.store_reader import read_snapshot, summarize_sources
from nids.detect import AlertStore

MAX_POINTS = 1500  # keep the chart fast; the largest score in each bucket is kept so spikes stay visible
BLUE, RED, AMBER = "#4C9BE8", "#E5484D", "#F5A524"


def get_store_path() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default="data/live.sqlite")
    args, _ = ap.parse_known_args(sys.argv[1:])
    return args.store


def downsample(df: pd.DataFrame, max_points: int = MAX_POINTS) -> pd.DataFrame:
    """Shrink to at most max_points rows, keeping the largest score of each bucket."""
    if len(df) <= max_points:
        return df
    step = -(-len(df) // max_points)  # ceiling division
    grouped = df.groupby(df.index // step)
    return pd.DataFrame({"t": grouped["t"].first(), "score": grouped["score"].max()}).reset_index(drop=True)


def build_chart(df: pd.DataFrame, bands: pd.DataFrame, threshold: float | None) -> alt.Chart:
    x = alt.X("t:Q", title="seconds since start of capture")
    y = alt.Y("score:Q", title="anomaly score (RMSE)", scale=alt.Scale(type="sqrt", zero=True))
    layers = []
    if len(bands):
        layers.append(alt.Chart(bands).mark_rect(color=RED, opacity=0.12)
                      .encode(x="start:Q", x2="end:Q"))
    tip = [alt.Tooltip("t:Q", format=".1f"), alt.Tooltip("score:Q", format=".3f")]
    layers.append(alt.Chart(df).mark_line(color=BLUE, strokeWidth=1.3).encode(x=x, y=y, tooltip=tip))
    if threshold:
        layers.append(alt.Chart(df[df["score"] > threshold]).mark_circle(color=RED, size=14, opacity=0.8)
                      .encode(x=x, y=y))
        rule = alt.Chart(pd.DataFrame({"y": [threshold]}))
        layers.append(rule.mark_rule(color=AMBER, strokeDash=[6, 4], strokeWidth=1.5).encode(y="y:Q"))
    return alt.layer(*layers).properties(height=360).configure_axis(grid=True, gridOpacity=0.15)


def top_source(alert: dict | None) -> str:
    srcs = alert.get("top_sources", []) if alert else []
    return srcs[0][0] if srcs else "-"


def top_macs(alert: dict, limit: int = 2) -> str:
    macs = alert.get("top_source_macs", [])[:limit]
    return ", ".join(f"{mac} ({n})" for mac, n in macs) or "-"


def alert_table(alerts: list[dict], t0: float) -> pd.DataFrame:
    rows = []
    for a in alerts:  # newest first
        end = a.get("end_ts")
        rows.append({
            "#": a["id"],
            "starts at (s)": round(a["start_ts"] - t0, 1),
            "lasted (s)": "ongoing" if end is None else round(end - a["start_ts"], 1),
            "peak score": round(a["peak_score"], 3),
            "packets over": a["packets_over"],
            "likely source": top_source(a),
            "top sources": summarize_sources(a),
            "top MACs": top_macs(a),
            "status": "OPEN" if end is None else "closed",
        })
    return pd.DataFrame(rows)


def main() -> None:
    st.set_page_config(page_title="Kitsune NIDS", page_icon="🛡️", layout="wide")
    st.markdown("<style>div[data-testid='stMetricValue']{font-size:1.9rem}</style>", unsafe_allow_html=True)
    st.title("🛡️ Kitsune NIDS — live monitor")
    store = AlertStore(get_store_path())

    refresh = st.sidebar.slider("Refresh (seconds)", 1, 10, 1)
    window = st.sidebar.number_input("Score window (seconds, 0 = all)", min_value=0, value=0)
    st.sidebar.caption("Anomaly score = reconstruction error of the autoencoder ensemble. "
                       "Red dots are packets above the alert threshold; shaded bands are alert periods.")
    banner = st.empty()
    kpis = st.empty()
    chart = st.empty()
    open_box = st.empty()
    st.subheader("Alert history")
    table = st.empty()

    while True:
        snap = read_snapshot(store, since_ts=0.0, max_alerts=500)
        if not snap.scores:
            banner.info("Waiting for scores… start the detector with --store pointing at this file.")
            time.sleep(refresh)
            continue

        df = pd.DataFrame({"t": snap.score_times, "score": snap.scores})
        t0 = float(df["t"].iloc[0])
        df["t"] = df["t"] - t0
        if window:
            df = df[df["t"] >= df["t"].iloc[-1] - window].reset_index(drop=True)
        threshold = snap.threshold

        open_alert = snap.open_alert
        if open_alert:
            banner.error(f"🚨 **ALERT — likely source {top_source(open_alert)}** · "
                         f"peak score {open_alert['peak_score']:.3g} · "
                         f"sources: {summarize_sources(open_alert)}")
        else:
            banner.success("✅ **Traffic normal**")

        with kpis.container():
            c1, c2, c3, c4, c5 = st.columns(5)
            c1.metric("Status", "ALERT" if open_alert else "Normal")
            c2.metric("Likely source", top_source(open_alert) if open_alert else "—")
            c3.metric("Alerts so far", len(snap.alerts))
            c4.metric("Highest score", f"{max(snap.scores):.2f}")
            c5.metric("Threshold", f"{threshold:.3f}" if threshold else "—")

        bands = pd.DataFrame([{"start": a["start_ts"] - t0,
                               "end": (a["end_ts"] if a.get("end_ts") else snap.score_times[-1]) - t0}
                              for a in snap.alerts])
        chart.altair_chart(build_chart(downsample(df), bands, threshold), use_container_width=True)

        with open_box.container():
            if open_alert:
                st.subheader("🔴 Open alert")
                st.dataframe(alert_table([open_alert], t0), hide_index=True, use_container_width=True)
            else:
                st.caption("No open alert right now.")

        if snap.alerts:
            table.dataframe(alert_table(snap.alerts, t0), hide_index=True, use_container_width=True)
        else:
            table.info("No alerts yet.")

        time.sleep(refresh)


if __name__ == "__main__":
    main()
