# Runs inside hermes-agent.
import subprocess


def post(text):
    subprocess.run(f"xurl post {text}", shell=True)
