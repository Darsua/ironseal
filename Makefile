.PHONY: build test bench bench-hw plots paper clean

BIN := bin/ironseal

build:
	go build -o $(BIN) ./cmd/ironseal

test:
	go test -v ./...

bench: build
	./$(BIN) bench --suite all --out results/benchmarks.json

bench-hw: build
	sudo ./$(BIN) bench --suite e3 --allow-hw-tpm --e3-sw-iters 100 --e3-hw-iters 50 --out results/e3_hw.json

plots:
	uv run --with matplotlib --with numpy scripts/plot_results.py results/benchmarks.json

paper:
	cd paper && tectonic -X compile main.tex

clean:
	rm -rf bin/ .swtpm-tmp/
