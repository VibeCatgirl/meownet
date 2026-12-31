package huggingface

import (
	"testing"

	"meownet/internal/protocol"
)

func TestPickRecommendedGGUF(t *testing.T) {
	files := []protocol.HFFile{
		{Filename: "mmproj-model-f16.gguf", Quant: "F16", Format: "gguf", SizeBytes: 100},
		{Filename: "model-Q2_K.gguf", Quant: "Q2_K", Format: "gguf", SizeBytes: 500},
		{Filename: "model-Q4_K_M.gguf", Quant: "Q4_K_M", Format: "gguf", SizeBytes: 900},
		{Filename: "model-Q8_0.gguf", Quant: "Q8_0", Format: "gguf", SizeBytes: 1600},
		{Filename: "config.json", Format: "config", SizeBytes: 10},
	}

	got, ok := PickRecommendedGGUF(files)
	if !ok {
		t.Fatal("expected a recommended gguf file")
	}
	if got.Filename != "model-Q4_K_M.gguf" {
		t.Fatalf("got %s, want model-Q4_K_M.gguf", got.Filename)
	}
}

func TestPickRecommendedGGUFBundleSplitShards(t *testing.T) {
	files := []protocol.HFFile{
		{Filename: "qwen2.5-coder-7b-instruct-q4_k_m-00002-of-00002.gguf", Quant: "Q4_K_M", Format: "gguf", SizeBytes: 689},
		{Filename: "qwen2.5-coder-7b-instruct-q4_k_m-00001-of-00002.gguf", Quant: "Q4_K_M", Format: "gguf", SizeBytes: 3900},
		{Filename: "qwen2.5-coder-7b-instruct-q8_0-00001-of-00003.gguf", Quant: "Q8_0", Format: "gguf", SizeBytes: 3000},
	}

	bundle, primary, ok := PickRecommendedGGUFBundle(files)
	if !ok {
		t.Fatal("expected split gguf bundle")
	}
	if len(bundle) != 2 {
		t.Fatalf("expected 2 shards, got %d: %+v", len(bundle), bundle)
	}
	if primary.Filename != "qwen2.5-coder-7b-instruct-q4_k_m-00001-of-00002.gguf" {
		t.Fatalf("got primary %s, want shard 00001", primary.Filename)
	}
}
