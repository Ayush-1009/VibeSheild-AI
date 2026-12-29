"""Compatibility check for the embedding runtime without contacting a model hub."""


def test_embedding_runtime_offline(tmp_path, monkeypatch):
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    from transformers import BertConfig, BertModel, BertTokenizer
    from app.services.rag_service import OwaspRagService

    # Create a miniature local model with no custom model code or downloaded data.
    config = BertConfig(vocab_size=8, hidden_size=16, num_hidden_layers=1,
                        num_attention_heads=2, intermediate_size=32)
    BertModel(config).save_pretrained(tmp_path, safe_serialization=True)
    vocab = ["[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]", "web", "security", "test"]
    BertTokenizer(vocab={word: i for i, word in enumerate(vocab)}).save_pretrained(tmp_path)
    monkeypatch.setenv("EMBEDDING_MODEL_NAME", str(tmp_path))
    rag = OwaspRagService()
    vectors = rag._get_embedder().encode(["web security", "test"], normalize_embeddings=True)
    assert vectors.shape == (2, 16)
    assert abs(float((vectors[0] ** 2).sum()) - 1) < 0.001
