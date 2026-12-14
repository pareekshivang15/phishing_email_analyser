import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

def show_risk_chart(history):
    if history.empty:
        st.info("Analyze an email to see the risk distribution.")
        return
    counts = history["Risk"].value_counts().reindex(["Low", "Medium", "High"], fill_value=0)
    fig, ax = plt.subplots(figsize=(6, 3.5))
    ax.bar(counts.index, counts.values)
    ax.set_title("Email Risk Distribution")
    ax.set_xlabel("Risk category")
    ax.set_ylabel("Number of emails")
    ax.grid(axis="y", alpha=0.25)
    st.pyplot(fig)
    plt.close(fig)

def show_score_chart(result):
    labels = ["Risk score", "Remaining to 10"]
    values = [min(result["score"], 10), max(10 - result["score"], 0)]
    fig, ax = plt.subplots(figsize=(6, 2.5))
    ax.barh(labels, values)
    ax.set_xlim(0, max(10, result["score"]))
    ax.set_title("Indicator Score (visual scale capped at 10)")
    ax.set_xlabel("Points")
    ax.grid(axis="x", alpha=0.25)
    st.pyplot(fig)
    plt.close(fig)
