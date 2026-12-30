.PHONY: install demo test lint format docker-build docker-demo clean

install:
	uv sync

samples/demo.pcap: scripts/generate_demo_pcap.py
	uv run python scripts/generate_demo_pcap.py

demo: samples/demo.pcap
	uv run pcap-triage analyze samples/demo.pcap --defang --json-out reports/demo_report.json --md-out reports/demo_report.md

test:
	uv run pytest -v

lint:
	uv run ruff check src tests scripts

format:
	uv run ruff format src tests scripts

docker-build: samples/demo.pcap
	docker build -t pcap-triage-cli .

docker-demo: docker-build
	docker run --rm -v "$(PWD)/reports:/reports" pcap-triage-cli analyze /app/samples/demo.pcap --json-out /reports/docker_report.json --md-out /reports/docker_report.md

clean:
	rm -rf reports .pytest_cache .ruff_cache dist build
