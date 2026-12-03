import AppKit
import Darwin
import SwiftUI

/// «¿Dónde está mi disco?» (03-12-2026): mapa de SOLO LECTURA de todo lo que ocupa la carpeta de inicio, incluidas
/// las zonas que el resto de la app protege y no recorre (AEON, Claude, Argos, la Biblioteca, Google Drive…).
/// Aquí no se borra ni se mueve nada: como mucho se abre la carpeta en el Finder. Existe porque el escaneo rápido y
/// «Archivos grandes» se saltaban esas zonas sin decirlo, y el disco llegó al 98 % sin que la app lo explicara.
struct NodoDisco: Identifiable, Hashable {
    let id: String          // ruta absoluta
    let nombre: String
    let tamano: Int64
    var hijos: [NodoDisco]?
    var nota: String?       // por qué el resto de la app no lo toca, o qué es

    var url: URL { URL(fileURLWithPath: id) }
}

struct MapaDisco {
    let raiz: [NodoDisco]
    let totalInicio: Int64
    let noAccesibles: Int
    let fecha: Date
    let duracion: TimeInterval
}

enum MedidorDisco {
    /// Una sola pasada con fts sobre la carpeta de inicio. Tamaño físico (bloques asignados): los archivos de Google
    /// Drive que están «solo en la nube» ocupan 0, que es justo lo que importa. No cruza a otros volúmenes.
    nonisolated static func medir(progreso: @escaping @Sendable (Int, String) -> Void) -> MapaDisco {
        let inicio = Date()
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let profundidad = 3
        var tam: [String: Int64] = [:]
        var pila: [String] = []          // rutas de los directorios abiertos hasta `profundidad`
        var noAccesibles = 0
        var ficheros = 0
        var total: Int64 = 0

        guard let c = strdup(home) else { return MapaDisco(raiz: [], totalInicio: 0, noAccesibles: 0, fecha: inicio, duracion: 0) }
        defer { free(c) }
        var rutas: [UnsafeMutablePointer<CChar>?] = [c, nil]
        guard let fts = fts_open(&rutas, FTS_PHYSICAL | FTS_XDEV | FTS_NOCHDIR, nil) else {
            return MapaDisco(raiz: [], totalInicio: 0, noAccesibles: 0, fecha: inicio, duracion: 0)
        }
        defer { fts_close(fts) }

        while let e = fts_read(fts) {
            let nivel = Int(e.pointee.fts_level)
            switch Int32(e.pointee.fts_info) {
            case FTS_D:
                if nivel >= 1 && nivel <= profundidad {
                    let p = String(cString: e.pointee.fts_path)
                    pila.append(p)
                    if tam[p] == nil { tam[p] = 0 }
                    if nivel == 1 { progreso(ficheros, (p as NSString).lastPathComponent) }
                }
            case FTS_DP:
                if nivel >= 1 && nivel <= profundidad { _ = pila.popLast() }
            case FTS_DNR, FTS_ERR, FTS_NS:
                noAccesibles += 1
                // Una carpeta que no se puede leer (p. ej. la Papelera sin «Acceso total al disco») llega primero como
                // FTS_D y se cierra con FTS_DNR en lugar de FTS_DP: hay que sacarla de la pila igualmente.
                if nivel >= 1 && nivel <= profundidad, pila.last == String(cString: e.pointee.fts_path) { _ = pila.popLast() }
            case FTS_F, FTS_SL, FTS_SLNONE, FTS_DEFAULT:
                guard let st = e.pointee.fts_statp else { continue }
                let b = Int64(st.pointee.st_blocks) * 512
                total += b
                ficheros += 1
                for p in pila { tam[p, default: 0] += b }
                if nivel >= 1 && nivel <= profundidad { tam[String(cString: e.pointee.fts_path), default: 0] += b }
                if ficheros % 50_000 == 0 { progreso(ficheros, "") }
            default:
                break
            }
        }

        var porPadre: [String: [String]] = [:]
        for p in tam.keys { porPadre[(p as NSString).deletingLastPathComponent, default: []].append(p) }

        func hijos(de padre: String, nivel: Int) -> [NodoDisco] {
            var res: [NodoDisco] = []
            for p in porPadre[padre] ?? [] {
                guard let t = tam[p], t > 0 else { continue }
                var n = NodoDisco(id: p, nombre: (p as NSString).lastPathComponent, tamano: t, nota: nota(p, home: home))
                if nivel < profundidad {
                    let h = hijos(de: p, nivel: nivel + 1)
                    if !h.isEmpty { n.hijos = h }
                }
                res.append(n)
            }
            res.sort { $0.tamano > $1.tamano }
            // Lo pequeño se agrupa para que la lista se lea de un vistazo.
            if res.count > 25 {
                let resto = res[25...].reduce(Int64(0)) { $0 + $1.tamano }
                res = Array(res.prefix(25))
                res.append(NodoDisco(id: padre + "/…otros", nombre: "Otros más pequeños", tamano: resto))
            }
            return res
        }

        let raiz = hijos(de: home, nivel: 1)
        return MapaDisco(raiz: raiz, totalInicio: total, noAccesibles: noAccesibles, fecha: inicio,
                         duracion: Date().timeIntervalSince(inicio))
    }

    /// Explica por qué una carpeta no aparece en el escaneo rápido ni en «Archivos grandes».
    nonisolated static func nota(_ ruta: String, home: String) -> String? {
        let rel = String(ruta.dropFirst(home.count + 1))
        let nombre = (ruta as NSString).lastPathComponent
        if rel.hasPrefix("Library/CloudStorage/GoogleDrive-") {
            return "Google Drive: archivos descargados en el Mac (lo que está solo en la nube no cuenta)"
        }
        if rel.hasPrefix("Library/CloudStorage") { return "Nube: archivos descargados en el Mac" }
        if rel.split(separator: "/").contains(where: { ProteccionGrandes.protegido(String($0)) }) {
            return "Protegido: la app nunca lo limpia, solo lo mide aquí"
        }
        if rel == "Library" || rel.hasPrefix("Library/") { return "Biblioteca: fuera de «Archivos grandes»" }
        if nombre == ".Trash" { return "Papelera: se libera al vaciarla" }
        return nil
    }
}

@MainActor
final class DondeEstaMiDiscoModelo: ObservableObject {
    @Published var mapa: MapaDisco?
    @Published var midiendo = false
    @Published var ficheros = 0
    @Published var carpeta = ""
    @Published var disco: (total: Int64, libre: Int64, libreConPurgable: Int64)?

    func leerDisco() {
        let v = try? URL(fileURLWithPath: NSHomeDirectory()).resourceValues(forKeys: [
            .volumeTotalCapacityKey, .volumeAvailableCapacityKey, .volumeAvailableCapacityForImportantUsageKey])
        if let t = v?.volumeTotalCapacity, let l = v?.volumeAvailableCapacity {
            disco = (Int64(t), Int64(l), v?.volumeAvailableCapacityForImportantUsage ?? Int64(l))
        }
    }

    func medir() async {
        guard !midiendo else { return }
        midiendo = true
        ficheros = 0
        carpeta = ""
        leerDisco()
        let m = await Task.detached(priority: .utility) {
            MedidorDisco.medir { n, c in
                Task { @MainActor [weak self] in
                    self?.ficheros = n
                    if !c.isEmpty { self?.carpeta = c }
                }
            }
        }.value
        mapa = m
        leerDisco()
        midiendo = false
    }
}

struct DondeEstaMiDiscoView: View {
    @StateObject private var m = DondeEstaMiDiscoModelo()

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("¿Dónde está mi disco?").font(.largeTitle.bold())
                    Text("Todo lo que ocupa tu carpeta de inicio, incluido lo que el resto de la app protege y no limpia (AEON, Claude, Argos, la Biblioteca, Google Drive). Solo lectura: desde aquí no se borra nada.")
                        .foregroundStyle(.secondary)
                }
                if let d = m.disco { tarjetaDisco(d) }
                if m.midiendo {
                    HStack(spacing: 12) {
                        ProgressView().controlSize(.small)
                        VStack(alignment: .leading) {
                            Text("Midiendo… \(Formato.numero(m.ficheros)) archivos" + (m.carpeta.isEmpty ? "" : " · \(m.carpeta)"))
                            Text("Recorre toda la carpeta de inicio: puede tardar varios minutos. Prioridad baja.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 10))
                }
                if let mapa = m.mapa { lista(mapa) } else if !m.midiendo {
                    Button { Task { await m.medir() } } label: {
                        Label("Medir todo el disco", systemImage: "chart.bar.doc.horizontal")
                    }
                    .controlSize(.large)
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding(24)
            .frame(maxWidth: 900, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .onAppear { m.leerDisco() }
    }

    private func tarjetaDisco(_ d: (total: Int64, libre: Int64, libreConPurgable: Int64)) -> some View {
        let usado = d.total - d.libre
        let inicio = m.mapa?.totalInicio ?? 0
        let fuera = max(0, usado - inicio)
        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                BarraSegmentos(segmentos: m.mapa == nil
                               ? [.init(valor: Double(usado), color: .accentColor)]
                               : [.init(valor: Double(inicio), color: .accentColor), .init(valor: Double(fuera), color: .gray)],
                               total: Double(d.total), alto: 14)
                HStack(spacing: 18) {
                    if m.mapa != nil {
                        Leyenda(color: .accentColor, titulo: "Tu carpeta", valor: Formato.bytes(inicio))
                        Leyenda(color: .gray, titulo: "macOS, apps y resto", valor: Formato.bytes(fuera))
                    } else {
                        Leyenda(color: .accentColor, titulo: "Usado", valor: Formato.bytes(usado))
                    }
                    Leyenda(color: .secondary.opacity(0.3), titulo: "Libre de verdad", valor: Formato.bytes(d.libre))
                    Spacer()
                    Text("Disco de \(Formato.bytes(d.total))").foregroundStyle(.secondary).font(.callout)
                }
                if d.libreConPurgable > d.libre {
                    Text("El Finder puede mostrar \(Formato.bytes(d.libreConPurgable)) libres: suma lo «purgable» (cachés y copias que macOS borra solo cuando le hace falta).")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .padding(6)
        } label: {
            Label("Disco de arranque", systemImage: "internaldrive")
        }
    }

    private func lista(_ mapa: MapaDisco) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Tu carpeta de inicio").font(.title2.bold())
                Spacer()
                Text("Medido \(Formato.relativa(mapa.fecha)) en \(Int(mapa.duracion)) s").font(.caption).foregroundStyle(.secondary)
                Button { Task { await m.medir() } } label: { Label("Volver a medir", systemImage: "arrow.clockwise") }
                    .disabled(m.midiendo)
            }
            if mapa.noAccesibles > 0 {
                Text("\(Formato.numero(mapa.noAccesibles)) carpetas sin permiso de lectura no se han podido medir (dale «Acceso total al disco» a la app en Ajustes del Sistema para incluirlas).")
                    .font(.caption).foregroundStyle(.orange)
            }
            VStack(spacing: 0) {
                OutlineGroup(mapa.raiz, children: \.hijos) { n in
                    fila(n, total: mapa.totalInicio)
                }
            }
            .padding(8)
            .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 10))
        }
    }

    private func fila(_ n: NodoDisco, total: Int64) -> some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(n.nombre).lineLimit(1).truncationMode(.middle)
                if let nota = n.nota {
                    Text(nota).font(.caption).foregroundStyle(nota.hasPrefix("Protegido") ? .orange : .secondary)
                }
            }
            Spacer()
            BarraSegmentos(segmentos: [.init(valor: Double(n.tamano), color: n.nota?.hasPrefix("Protegido") == true ? .orange : .accentColor)],
                           total: Double(max(total, 1)), alto: 6)
                .frame(width: 120)
            Text(Formato.bytes(n.tamano)).monospacedDigit().frame(width: 90, alignment: .trailing)
            if !n.id.hasSuffix("…otros") {
                Button { NSWorkspace.shared.activateFileViewerSelecting([n.url]) } label: { Image(systemName: "magnifyingglass") }
                    .buttonStyle(.borderless)
                    .help("Mostrar en el Finder")
            }
        }
        .padding(.vertical, 3)
    }
}
