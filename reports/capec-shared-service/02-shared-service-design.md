# Shared service design

`SharedCapecService` owns relationship lookup, candidate generation, rank strategy, status policy, explanations and serialization. Routes retain HTTP concerns and add `capec_selection`. Ranking remains UNDECIDED. Compatibility defaults: Flask=`flask_tfidf_legacy`, FastAPI=`fastapi_tfidf_legacy`; configure via `V2A_CAPEC_RANKING_METHOD` or Flask factory option. Different defaults preserve legacy selection and do not express a canonical choice.
