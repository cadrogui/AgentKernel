//! Compilador por capas (Builder): junta las secciones de los proveedores de cada capa, aplica el
//! presupuesto de la capa por prioridad y fija L0 por hash.

use ak_domain::{PrefixDivergence, PrefixLayer, PrefixSpan, first_divergence};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::ContextError;
use crate::providers::MemoryPointer;
use crate::providers::{
    CoveredEvents, IncidentPackage, IssueTask, L0Provider, L1Provider, L2Provider, PreviousHandoff,
    ProjectBrief, ProjectIdentity, RoleCharter, RoleIdentity, RoleSkills, RoleTools,
    SkillsDirectory, WorldFacts,
};
use crate::role::RoleContext;
use crate::section::{Layer, ProjectContext, Section, WakeContext};
use crate::tokens::{HeuristicEstimator, TokenEstimator};

/// Separador entre secciones de una capa y entre capas.
pub const SEPARATOR: &str = "\n\n";
/// Marca al final de una sección recortada.
pub const TRUNCATION_MARK: &str = "\n[… recortado por presupuesto de contexto]";
/// Por debajo de esto (tokens disponibles para el contenido) una sección recortable se omite.
const MIN_TRUNCATED_TOKENS: u32 = 32;

/// SHA-256 en hex de los bytes de L0. Se registra en `runs.l0_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct L0Hash(String);

impl L0Hash {
    pub fn of(text: &str) -> Self {
        Self(hex::encode(Sha256::digest(text.as_bytes())))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for L0Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum SectionStatus {
    Included,
    /// Entró recortada: `original_tokens` era su tamaño entero.
    Truncated {
        original_tokens: u32,
    },
    /// Quedó fuera por presupuesto.
    Omitted {
        original_tokens: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SectionReport {
    pub id: String,
    pub priority: u8,
    /// Tokens estimados que ocupa en la capa (0 si se omitió).
    pub tokens: u32,
    #[serde(flatten)]
    pub status: SectionStatus,
}

/// Una capa compilada: su texto (secciones en orden de render, separadas por [`SEPARATOR`]) y
/// qué pasó con cada sección.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompiledLayer {
    pub layer: Layer,
    #[serde(skip)]
    pub text: String,
    /// Tokens estimados del texto; siempre ≤ `budget`.
    pub tokens: u32,
    pub budget: u32,
    pub sections: Vec<SectionReport>,
    /// Rango de bytes `[start, end)` de cada sección incluida dentro de `text`, en orden
    /// (E10-S4: el diff de prefijos dice qué sección contiene el primer byte distinto).
    #[serde(skip)]
    pub spans: Vec<(String, std::ops::Range<usize>)>,
}

impl CompiledLayer {
    /// Rangos de las secciones como [`PrefixSpan`], desplazados `base` bytes.
    fn prefix_spans(&self, layer: PrefixLayer, base: usize) -> Vec<PrefixSpan> {
        let at = |n: usize| u32::try_from(base + n).unwrap_or(u32::MAX);
        self.spans
            .iter()
            .map(|(id, range)| PrefixSpan {
                layer,
                section: id.clone(),
                start: at(range.start),
                end: at(range.end),
            })
            .collect()
    }

    /// Primer byte distinto entre dos compilaciones de la misma capa (deriva de L0).
    pub fn divergence(
        &self,
        other: &CompiledLayer,
        layer: PrefixLayer,
    ) -> Option<PrefixDivergence> {
        first_divergence(
            self.text.as_bytes(),
            &self.prefix_spans(layer, 0),
            other.text.as_bytes(),
            &other.prefix_spans(layer, 0),
        )
    }

    /// Secciones recortadas u omitidas.
    pub fn cut(&self) -> impl Iterator<Item = &SectionReport> {
        self.sections
            .iter()
            .filter(|s| s.status != SectionStatus::Included)
    }
}

/// L0 de un rol compilada una vez (al cargar el rol) con su hash: la referencia contra la que se
/// verifica cada compilación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedL0 {
    pub layer: CompiledLayer,
    pub hash: L0Hash,
}

/// Resultado de compilar las tres capas para un wake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompiledPrompt {
    pub l0_hash: L0Hash,
    pub l0: CompiledLayer,
    pub l1: CompiledLayer,
    pub l2: CompiledLayer,
}

/// Prefijo cacheable de una corrida (E10-S4, ADR-0064): el system prompt que entrega el worker
/// (L0, separador, L1 y `\n`; el mismo texto que [`crate::RenderedPrompt::system_prompt`]), su
/// SHA-256 en hex y los rangos de bytes de cada sección.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixSnapshot {
    pub text: String,
    pub hash: String,
    pub spans: Vec<PrefixSpan>,
}

impl CompiledPrompt {
    /// Prefijo de la corrida con sus rangos por sección.
    pub fn prefix(&self) -> PrefixSnapshot {
        let text = format!("{}{SEPARATOR}{}\n", self.l0.text, self.l1.text);
        let mut spans = self.l0.prefix_spans(PrefixLayer::L0, 0);
        spans.extend(
            self.l1
                .prefix_spans(PrefixLayer::L1, self.l0.text.len() + SEPARATOR.len()),
        );
        PrefixSnapshot {
            hash: hex::encode(Sha256::digest(text.as_bytes())),
            text,
            spans,
        }
    }

    pub fn layers(&self) -> [&CompiledLayer; 3] {
        [&self.l0, &self.l1, &self.l2]
    }

    /// Lo que quedó fuera o recortado, por capa.
    pub fn cut(&self) -> Vec<(Layer, &SectionReport)> {
        self.layers()
            .into_iter()
            .flat_map(|l| l.cut().map(move |s| (l.layer, s)))
            .collect()
    }

    /// Reporte sin contenido (ids, prioridades y tokens) para el spool y los logs.
    pub fn report_json(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("el reporte siempre serializa")
    }
}

pub struct ContextCompiler {
    l0: Vec<Box<dyn L0Provider>>,
    l1: Vec<Box<dyn L1Provider>>,
    l2: Vec<Box<dyn L2Provider>>,
    estimator: Box<dyn TokenEstimator>,
}

impl std::fmt::Debug for ContextCompiler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextCompiler")
            .field("l0_providers", &self.l0.len())
            .field("l1_providers", &self.l1.len())
            .field("l2_providers", &self.l2.len())
            .finish()
    }
}

#[derive(Default)]
pub struct ContextCompilerBuilder {
    l0: Vec<Box<dyn L0Provider>>,
    l1: Vec<Box<dyn L1Provider>>,
    l2: Vec<Box<dyn L2Provider>>,
    estimator: Option<Box<dyn TokenEstimator>>,
}

impl ContextCompilerBuilder {
    pub fn l0(mut self, provider: impl L0Provider + 'static) -> Self {
        self.l0.push(Box::new(provider));
        self
    }

    pub fn l1(mut self, provider: impl L1Provider + 'static) -> Self {
        self.l1.push(Box::new(provider));
        self
    }

    pub fn l2(mut self, provider: impl L2Provider + 'static) -> Self {
        self.l2.push(Box::new(provider));
        self
    }

    pub fn estimator(mut self, estimator: impl TokenEstimator + 'static) -> Self {
        self.estimator = Some(Box::new(estimator));
        self
    }

    pub fn build(self) -> ContextCompiler {
        ContextCompiler {
            l0: self.l0,
            l1: self.l1,
            l2: self.l2,
            estimator: self
                .estimator
                .unwrap_or_else(|| Box::new(HeuristicEstimator)),
        }
    }
}

impl ContextCompiler {
    pub fn builder() -> ContextCompilerBuilder {
        ContextCompilerBuilder::default()
    }

    /// Proveedores por defecto, en orden de render.
    pub fn standard() -> Self {
        Self::builder()
            .l0(RoleIdentity)
            .l0(RoleTools)
            .l0(RoleSkills)
            .l0(RoleCharter)
            .l1(ProjectIdentity)
            .l1(ProjectBrief)
            .l2(IssueTask)
            .l2(SkillsDirectory)
            .l2(PreviousHandoff)
            .l2(IncidentPackage)
            .l2(WorldFacts)
            .l2(MemoryPointer)
            .l2(CoveredEvents)
            .build()
    }

    pub fn estimate(&self, text: &str) -> u32 {
        self.estimator.estimate(text)
    }

    /// Compila L0 del rol y fija su hash. Solo depende del rol. Falla si una sección
    /// obligatoria no entra en el presupuesto de L0.
    pub fn pin_l0(&self, role: &RoleContext) -> Result<PinnedL0, ContextError> {
        let sections = self.l0.iter().flat_map(|p| p.sections(role)).collect();
        let layer = self.fit(Layer::L0, sections, role.budgets.l0)?;
        let hash = L0Hash::of(&layer.text);
        Ok(PinnedL0 { layer, hash })
    }

    /// Verificación al cargar un rol: fija L0 y comprueba que un wake mínimo (sin proyecto, con
    /// tarea vacía) compila, para que un presupuesto absurdo falle al arrancar y no en cada
    /// corrida.
    pub fn check_role(&self, role: &RoleContext) -> Result<PinnedL0, ContextError> {
        let pinned = self.pin_l0(role)?;
        self.compile(
            role,
            &pinned,
            &ProjectContext::default(),
            &WakeContext::default(),
        )?;
        Ok(pinned)
    }

    /// Compila las tres capas. L0 se recompila y tiene que coincidir byte a byte con la fijada
    /// al cargar el rol; si no, es deriva (un proveedor metió bytes variables) y no se corre.
    pub fn compile(
        &self,
        role: &RoleContext,
        pinned: &PinnedL0,
        project: &ProjectContext,
        wake: &WakeContext,
    ) -> Result<CompiledPrompt, ContextError> {
        let l0 = self.pin_l0(role)?;
        if l0.hash != pinned.hash {
            let divergence = pinned.layer.divergence(&l0.layer, PrefixLayer::L0);
            return Err(ContextError::L0Drift {
                role: role.name.clone(),
                expected: pinned.hash.to_string(),
                actual: l0.hash.to_string(),
                offset: divergence.as_ref().map_or(0, |d| d.offset),
                section: divergence.and_then(|d| d.section),
            });
        }
        let l1_sections = self.l1.iter().flat_map(|p| p.sections(project)).collect();
        let l2_sections = self.l2.iter().flat_map(|p| p.sections(wake)).collect();
        Ok(CompiledPrompt {
            l0_hash: l0.hash,
            l0: l0.layer,
            l1: self.fit(Layer::L1, l1_sections, role.budgets.l1)?,
            l2: self.fit(Layer::L2, l2_sections, role.budgets.l2)?,
        })
    }

    /// Cuánto ocupa un texto dentro de la capa (con su separador). Como el estimador es
    /// subaditivo, la suma de costos acota el total de la capa.
    fn cost(&self, text: &str) -> u32 {
        self.estimator.estimate(&format!("{text}{SEPARATOR}"))
    }

    /// Aplica el presupuesto. Orden de decisión: obligatorias primero, después prioridad
    /// (desc), `tiebreak` (desc) y orden de declaración. Lo que entra queda; lo recortable se
    /// recorta al espacio que queda; una obligatoria que no entra hace fallar la capa; el resto
    /// se omite. Un encabezado de grupo sin ninguna sección del grupo se omite. El texto final
    /// respeta el orden de declaración.
    fn fit(
        &self,
        layer: Layer,
        sections: Vec<Section>,
        budget: u32,
    ) -> Result<CompiledLayer, ContextError> {
        use std::cmp::Reverse;
        let mut order: Vec<usize> = (0..sections.len()).collect();
        order.sort_by_key(|&i| {
            let s = &sections[i];
            (
                Reverse(s.required),
                Reverse(s.priority),
                Reverse(s.tiebreak),
                i,
            )
        });
        let mut remaining = budget;
        let mut kept: Vec<Option<String>> = vec![None; sections.len()];
        let mut reports: Vec<Option<SectionReport>> = vec![None; sections.len()];
        for i in order {
            let section = &sections[i];
            let full_text = section.text();
            let full = self.cost(&full_text);
            let (text, status, tokens) = if full <= remaining {
                (Some(full_text), SectionStatus::Included, full)
            } else if let Some(cut) = section
                .truncatable
                .then(|| self.truncate(section, remaining))
                .flatten()
            {
                let tokens = self.cost(&cut);
                let status = SectionStatus::Truncated {
                    original_tokens: full,
                };
                (Some(cut), status, tokens)
            } else if section.required {
                return Err(ContextError::BudgetTooSmall {
                    layer,
                    section: section.id.clone(),
                    needed: full,
                    budget,
                });
            } else {
                let status = SectionStatus::Omitted {
                    original_tokens: full,
                };
                (None, status, 0)
            };
            remaining -= tokens;
            kept[i] = text;
            reports[i] = Some(SectionReport {
                id: section.id.clone(),
                priority: section.priority,
                tokens,
                status,
            });
        }
        // Encabezados de grupos que quedaron vacíos.
        for (i, section) in sections.iter().enumerate() {
            let Some(group) = &section.header_of else {
                continue;
            };
            let any_member = sections
                .iter()
                .zip(&kept)
                .any(|(s, k)| s.group.as_ref() == Some(group) && k.is_some());
            if kept[i].is_some() && !any_member {
                kept[i] = None;
                if let Some(report) = reports[i].as_mut() {
                    report.status = SectionStatus::Omitted {
                        original_tokens: report.tokens,
                    };
                    report.tokens = 0;
                }
            }
        }
        let mut text = String::new();
        let mut spans = Vec::new();
        for (section, kept) in sections.iter().zip(kept) {
            let Some(kept) = kept else { continue };
            if !text.is_empty() {
                text.push_str(SEPARATOR);
            }
            let start = text.len();
            text.push_str(&kept);
            spans.push((section.id.clone(), start..text.len()));
        }
        Ok(CompiledLayer {
            layer,
            tokens: self.estimator.estimate(&text),
            text,
            budget,
            sections: reports.into_iter().flatten().collect(),
            spans,
        })
    }

    /// El prefijo más largo (en caracteres) de `body` que, con la marca de recorte y el
    /// `prefix`/`suffix` de la sección, cabe en `room`; `None` si queda menos de
    /// [`MIN_TRUNCATED_TOKENS`] para el contenido.
    fn truncate(&self, section: &Section, room: u32) -> Option<String> {
        let frame = format!("{}{TRUNCATION_MARK}{}", section.prefix, section.suffix);
        if room < self.cost(&frame) + MIN_TRUNCATED_TOKENS {
            return None;
        }
        let body = &section.body;
        let bounds: Vec<usize> = body.char_indices().map(|(i, _)| i).collect();
        let candidate = |n: usize| {
            let end = bounds.get(n).copied().unwrap_or(body.len());
            format!(
                "{}{}{TRUNCATION_MARK}{}",
                section.prefix,
                body[..end].trim_end(),
                section.suffix
            )
        };
        // Búsqueda binaria del mayor n con cost(candidate(n)) ≤ room (monótono en n).
        let (mut lo, mut hi) = (0usize, bounds.len());
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if self.cost(&candidate(mid)) <= room {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        let cut = candidate(lo);
        (self.cost(&cut) <= room).then_some(cut)
    }
}
