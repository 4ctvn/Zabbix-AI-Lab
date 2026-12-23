class ProviderError(RuntimeError):
    def __init__(self, code, metadata):
        self.code = code
        self.metadata = dict(metadata)
        super().__init__(f"{metadata['provider']}: {code}")
