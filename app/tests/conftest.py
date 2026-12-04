import os
import sys
import tempfile
from pathlib import Path

# Usa um diretório de dados temporário e isolado para os testes, para nunca
# tocar nos dados reais do usuário em ~/.local/share/investigador.
_tmp_dir = tempfile.mkdtemp(prefix="investigador_test_")
os.environ["INVESTIGADOR_DATA_DIR"] = _tmp_dir

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app import db  # noqa: E402

db.init_db()
