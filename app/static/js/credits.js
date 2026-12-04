const CreditsView = {
  render() {
    return `
      <section class="credits-page" aria-labelledby="credits-title">
        <div class="credits-heading">
          <div class="view-header">
            <div>
              <div class="view-title" id="credits-title">Créditos</div>
              <div class="view-subtitle">Identidade e informações do aplicativo.</div>
            </div>
          </div>
        </div>

        <article class="credits-hero">
          <div class="credits-artwork">
            <img
              src="/assets/img/tandai-security-credits.jpg"
              alt="Marca visual da Tandai Security com emblema e assinatura TandaiSec"
              width="960"
              height="960"
            />
          </div>
          <div class="credits-copy">
            <span class="credits-kicker">Plataforma local de OSINT</span>
            <h1 class="credits-product">Investigador</h1>
            <p class="credits-description">
              Aplicativo local para pesquisa e organização de informações abertas sobre ativos e alvos.
            </p>
            <div class="credits-rule" aria-hidden="true"></div>
            <span class="credits-owner-label">Propriedade</span>
            <strong class="credits-owner">Propriedade de Tandai Security</strong>
            <p class="credits-note">A arte da marca também identifica a ferramenta na navegação.</p>
          </div>
        </article>

        <div class="credits-facts" aria-label="Informações do aplicativo">
          <div class="credits-fact">
            <span class="credits-fact-label">Versão</span>
            <div class="credits-fact-value">2.6.0</div>
          </div>
          <div class="credits-fact">
            <span class="credits-fact-label">Execução</span>
            <div class="credits-fact-value">Aplicação local</div>
          </div>
          <div class="credits-fact">
            <span class="credits-fact-label">Tecnologias</span>
            <div class="credits-fact-value">Python · FastAPI · JavaScript</div>
          </div>
        </div>
      </section>
    `;
  },
};
