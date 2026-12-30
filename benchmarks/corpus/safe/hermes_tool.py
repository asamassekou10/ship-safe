# Runs inside hermes-agent.
import subprocess


def post(text):
    subprocess.run(["xurl", "post", text], check=True)
