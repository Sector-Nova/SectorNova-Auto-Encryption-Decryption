import base64
import streamlit as st
from src.automate import auto_process

st.set_page_config(
    page_title="Automated Encryption & Decryption System",
    page_icon="🔐",
    layout="wide",
)

st.title("🔐 Automated Encryption & Decryption System")
st.markdown(
    "Single-box autonomous pipeline: **readable text is automatically encrypted (AES-256-GCM)**, "
    "while **unreadable text / ciphertext is automatically identified, decoded, and decrypted**."
)

with st.sidebar:
    st.header("⚙️ Pipeline Configuration")
    mode_label = st.selectbox(
        "Mode Override",
        ["Auto-Detect (Smart)", "Force Encryption", "Force Decryption"],
    )
    mode_map = {
        "Auto-Detect (Smart)": "auto",
        "Force Encryption": "encrypt",
        "Force Decryption": "decrypt",
    }
    max_depth = st.slider("Layered Decryption Max Depth", 1, 3, 2)

    st.markdown("---")
    st.markdown("### 📊 Model Info")
    st.info(
        "Dataset: 20,000 records (8 balanced classes)\n"
        "Classifier: XGBoost + rule-based checks\n"
        "Test Macro F1: ~63.4% (chance = 12.5%)"
    )

col1, col2 = st.columns([2, 1])

with col1:
    if "sample_input" not in st.session_state:
        st.session_state["sample_input"] = ""
    user_input = st.text_area(
        "Input Text (Plaintext OR Ciphertext / Encoded Data / Hash):",
        value=st.session_state["sample_input"],
        height=150,
        placeholder="Type readable text to auto-encrypt, or paste ciphertext / Base64 / Hex / Morse / Caesar / hash to auto-decrypt...",
    )
    key_input = st.text_input(
        "Optional Passphrase / Key:",
        type="password",
        help="Optional for auto-encrypt (a random key is generated if empty). Required to decrypt AES-256-GCM ciphertexts.",
    )

with col2:
    st.markdown("### 💡 Quick Examples")
    if st.button("Readable Plaintext (Auto-Encrypt)"):
        st.session_state["sample_input"] = "The quick brown fox jumps over the lazy dog."
        st.rerun()
    if st.button("Layered Base64 + Caesar (Auto-Decrypt)"):
        caesar = "".join(
            chr((ord(c) - (65 if c.isupper() else 97) + 3) % 26 + (65 if c.isupper() else 97))
            if c.isalpha() else c
            for c in "Attack at dawn"
        )
        st.session_state["sample_input"] = base64.b64encode(caesar.encode()).decode()
        st.rerun()
    if st.button("Hex Encoded (Auto-Decrypt)"):
        st.session_state["sample_input"] = b"Hello secret world".hex()
        st.rerun()
    if st.button("SHA-256 Hash (Identify Only)"):
        st.session_state["sample_input"] = (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        st.rerun()

if st.button("🚀 Auto Analyze & Execute", type="primary"):
    if not user_input.strip():
        st.warning("Please provide input text.")
    else:
        result = auto_process(
            text=user_input,
            key=key_input or None,
            mode=mode_map[mode_label],
            max_depth=max_depth,
        )

        readability = result["readability"]
        details = readability["details"]

        st.markdown("---")
        st.subheader("🔍 Automated Analysis & Decision")

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Readability Score", f"{readability['score'] * 100:.1f}%")
        c2.metric("Confidence", f"{result['confidence'] * 100:.1f}%")
        c3.metric("Entropy", f"{details['entropy']:.2f}")
        c4.metric("Action", result["action"])

        if result["action"] == "ENCRYPT":
            st.success(f"Detected **READABLE TEXT** → Auto-encrypted with **{result['algorithm']}**.")
            st.markdown("### 🔒 Ciphertext (Base64)")
            st.code(result["output"], language="text")
            if result["generated_key"]:
                st.warning(
                    f"No passphrase provided. Generated random passphrase (save it to decrypt later): "
                    f"`{result['generated_key']}`"
                )
        elif result["action"] == "DECRYPT":
            st.success(f"Detected **UNREADABLE INPUT** → Auto-decrypted via **{result['algorithm']}**.")
            st.markdown("### 🔓 Recovered Plaintext")
            st.code(result["output"], language="text")
        elif result["action"] == "IDENTIFY_ONLY":
            st.warning(f"Detected **{result['algorithm']}** — {result['reason']}")
        else:
            st.error(f"Decryption failed — {result['reason']}")

        if result["top_predictions"]:
            st.markdown("### 🏷️ Top 3 Algorithm Predictions (Rules + ML)")
            for idx, pred in enumerate(result["top_predictions"], start=1):
                st.write(f"**{idx}. {pred['algorithm']}** — `{pred['confidence'] * 100:.1f}%`")

        st.markdown("### 📋 Execution Steps")
        for idx, step in enumerate(result["steps"], start=1):
            st.markdown(f"{idx}. {step}")

        if result["candidates"]:
            with st.expander("Show Ranked Candidates (each labelled by algorithm)"):
                for cand in result["candidates"]:
                    st.write(f"**{cand['method']}** | Readability Score: `{cand['score']:.3f}`")
                    st.code(cand["output"], language="text")
