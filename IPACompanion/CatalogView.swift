import SwiftUI
import MarkdownUI

@MainActor
final class CatalogModel: ObservableObject {
    @Published var releases:[ReleaseApp]=[]
    @Published var loading=false
    @Published var error:String?
    @Published var companionUpdate:ReleaseApp?
    @Published var tracked:[String:String]=UserDefaults.standard.dictionary(forKey:"trackedVersions") as? [String:String] ?? [:]
    private let endpoint="https://api.github.com/repos/tling0001/chromium-ipa/releases"
    private static let installedCompanionVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0"
    func track(_ app:ReleaseApp,installedVersion:String){tracked[app.bundleID ?? app.appName]=installedVersion;UserDefaults.standard.set(tracked,forKey:"trackedVersions")}
    func untrack(_ app:ReleaseApp){tracked.removeValue(forKey:app.bundleID ?? app.appName);UserDefaults.standard.set(tracked,forKey:"trackedVersions")}
    func trackedVersion(_ app:ReleaseApp)->String?{tracked[app.bundleID ?? app.appName]}
    func isTracked(_ app:ReleaseApp)->Bool{trackedVersion(app) != nil}
    func hasUpdate(_ app:ReleaseApp)->Bool{guard let installed=trackedVersion(app),let latest=app.appVersion else{return false};return compareVersions(latest,installed)>0}
    private func compareVersions(_ lhs:String,_ rhs:String)->Int{
        let a=lhs.split(whereSeparator:{ !$0.isNumber }).compactMap{Int($0)},b=rhs.split(whereSeparator:{ !$0.isNumber }).compactMap{Int($0)}
        for i in 0..<max(a.count,b.count){let x=i<a.count ? a[i]:0,y=i<b.count ? b[i]:0;if x != y{return x>y ? 1:-1}};return 0
    }
    func load() async {
        guard !loading else { return }
        loading = true
        error = nil
        defer { loading = false }

        do {
            var allReleases: [ReleaseApp] = []
            // Match the website catalog: fetch up to 10 pages of 100 releases.
            // GitHub's releases endpoint returns only one page per request.
            for page in 1...10 {
                guard let url = URL(string: "\(endpoint)?per_page=100&page=\(page)") else {
                    throw URLError(.badURL)
                }
                var request = URLRequest(url: url)
                request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
                request.setValue("IPA-Library-SwiftUI", forHTTPHeaderField: "User-Agent")
                let (data, response) = try await URLSession.shared.data(for: request)
                guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                    throw URLError(.badServerResponse)
                }
                let batch = try JSONDecoder().decode([ReleaseApp].self, from: data)
                allReleases.append(contentsOf: batch)
                if batch.count < 100 { break }
            }

            releases = allReleases.filter { $0.ipa != nil && $0.bundleID != nil }
            companionUpdate = releases
                .filter { $0.bundleID == "com.tling0001.IPACompanion" && compareVersions($0.appVersion ?? $0.tag_name, Self.installedCompanionVersion) > 0 }
                .sorted { ($0.published_at ?? "") > ($1.published_at ?? "") }
                .first
        } catch {
            self.error = "Unable to load releases: \(error.localizedDescription)"
        }
    }
    var catalog:[ReleaseApp]{Dictionary(grouping:releases,by:{$0.bundleID ?? $0.appName}).values.compactMap{$0.sorted{($0.published_at ?? "") > ($1.published_at ?? "")}.first}.sorted{($0.published_at ?? "") > ($1.published_at ?? "")}}
    func icon(for app:ReleaseApp)->ReleaseApp.Asset? {
        let key = app.bundleID ?? app.appName
        return releases.filter { ($0.bundleID ?? $0.appName) == key && $0.icon != nil }
            .sorted { ($0.published_at ?? "") > ($1.published_at ?? "") }.first?.icon
    }
    var trackedApps:[ReleaseApp]{catalog.filter{isTracked($0)}}
    var updateApps:[ReleaseApp]{
        var result=trackedApps.filter{hasUpdate($0)}
        if let companionUpdate, !result.contains(where:{$0.bundleID == companionUpdate.bundleID}) { result.append(companionUpdate) }
        return result
    }
    func updateAvailable(_ app:ReleaseApp)->Bool {
        if app.bundleID == "com.tling0001.IPACompanion" { return companionUpdate != nil }
        return hasUpdate(app)
    }
}

struct CatalogView:View{
    @StateObject private var model=CatalogModel()
    @State private var query=""
    var filtered:[ReleaseApp]{model.catalog.filter{query.isEmpty || $0.appName.localizedCaseInsensitiveContains(query) || ($0.bundleID ?? "").localizedCaseInsensitiveContains(query)}}
    var body:some View{
        TabView{
            NavigationStack{
                catalogList(filtered)
                    .navigationDestination(for: Int.self) { appID in
                        if let app = model.catalog.first(where: { $0.id == appID }) {
                            ReleaseDetail(app: app, model: model)
                        } else {
                            ContentUnavailableView("App unavailable", systemImage: "app.dashed", description: Text("This release is no longer in the catalog."))
                        }
                    }
                    .navigationTitle("IPA Library")
                    .searchable(text:$query,prompt:"Search apps")
                    .toolbar{ToolbarItem(placement:.topBarTrailing){Button{Task{await model.load()}}label:{Image(systemName:"arrow.clockwise")}.buttonStyle(.plain)}}
            }.tabItem{Label("Catalog",systemImage:"square.grid.2x2")}
            NavigationStack{
                updatesList
                    .navigationDestination(for: Int.self) { appID in
                        if let app = model.catalog.first(where: { $0.id == appID }) {
                            ReleaseDetail(app: app, model: model)
                        } else {
                            ContentUnavailableView("App unavailable", systemImage: "app.dashed", description: Text("This release is no longer in the catalog."))
                        }
                    }
                    .navigationTitle("Updates")
                    .toolbar{ToolbarItem(placement:.topBarTrailing){Button{Task{await model.load()}}label:{Image(systemName:"arrow.clockwise")}.buttonStyle(.plain)}}
            }.tabItem{Label("Updates",systemImage:"arrow.up.circle")}.badge(model.updateApps.count)
        }
        .task{await model.load()}
    }
    @ViewBuilder private func catalogList(_ apps:[ReleaseApp])->some View{
        if model.loading && model.releases.isEmpty{ProgressView("Loading apps…")}
        else if let error=model.error,model.releases.isEmpty{ContentUnavailableView("Catalog unavailable",systemImage:"wifi.exclamationmark",description:Text(error)).overlay(alignment:.bottom){Button("Retry"){Task{await model.load()}}.padding(.bottom,40)}}
        else {
            GeometryReader { geometry in
                let columns = max(1, min(5, Int((geometry.size.width + 16) / 340)))
                ScrollView {
                    LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 16), count: columns), spacing: 16) {
                        ForEach(apps) { app in
                            AppListRow(app:app,model:model)
                                .padding(12)
                                .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 18))
                        }
                    }
                    .padding(16)
                }
            }
        }
    }
    private var updatesList:some View{
        List{
            if model.trackedApps.isEmpty{ContentUnavailableView("No tracked apps",systemImage:"bookmark",description:Text("Track apps from their catalog details to monitor version updates."))}
            if !model.updateApps.isEmpty{Section("Updates available"){ForEach(model.updateApps){app in AppListRow(app:app,model:model)}}}
            let current=model.trackedApps.filter{!model.hasUpdate($0)}
            if !current.isEmpty{Section("Up to date"){ForEach(current){app in AppListRow(app:app,model:model)}}}
        }.listStyle(.insetGrouped).scrollContentBackground(.hidden).refreshable{await model.load()}
    }
}

struct AppListRow:View{
    let app:ReleaseApp
    @ObservedObject var model:CatalogModel
    var body:some View{
        HStack(spacing:12){
            NavigationLink(value: app.id) {
                AppRow(app:app,icon:model.icon(for:app),trackedVersion:model.trackedVersion(app),updateAvailable:model.updateAvailable(app))
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .frame(maxWidth:.infinity,alignment:.leading)
            if app.signingMode.replacingOccurrences(of:" ",with:"") == "adhoc" {
                if let ota=app.otaURL { InstallPill(url:ota, title: model.updateAvailable(app) ? "Update" : "Install") }
                else { Text("Unavailable").font(.caption2.weight(.medium)).foregroundStyle(.secondary).padding(.horizontal,10).frame(height:26).accessibilityLabel("Install unavailable: no valid Ad Hoc manifest") }
            }
        }
    }
}

struct InstallPill:View{
    let url:URL
    var title:String="Install"
    @Environment(\.openURL) private var openURL
    var body:some View{
        Button { openURL(url) } label: {
            Text(title)
                .font(.system(size:14,weight:.semibold))
                .foregroundStyle(.white)
                .padding(.horizontal,14)
                .frame(height:28)
                .background(Color.accentColor,in:Capsule())
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .fixedSize()
        .accessibilityHint("Starts Ad Hoc installation using the iOS app installer")
    }
}

struct AppRow:View{
    let app:ReleaseApp
    var icon:ReleaseApp.Asset?=nil
    var trackedVersion:String?=nil
    var updateAvailable:Bool=false
    var body:some View{
        HStack(spacing:14){
            AsyncImage(url:(icon ?? app.icon)?.browser_download_url){image in image.resizable().scaledToFit()}placeholder:{Image(systemName:"app.fill").resizable().scaledToFit().padding(12).foregroundStyle(.secondary)}
                .frame(width:54,height:54).clipShape(RoundedRectangle(cornerRadius:13)).background(.thinMaterial,in:RoundedRectangle(cornerRadius:13))
            VStack(alignment:.leading,spacing:4){
                Text(app.appName).font(.headline);Text(app.bundleID ?? "").font(.caption).foregroundStyle(.secondary);Text("Version \(app.appVersion ?? app.tag_name)").font(.subheadline)
                if let trackedVersion{Text("Installed \(trackedVersion)").font(.caption).foregroundStyle(updateAvailable ? .orange:.secondary)}
                if updateAvailable{Label("Update available",systemImage:"arrow.up.circle.fill").font(.caption).foregroundStyle(.orange)}
            }
            Spacer(minLength:4)
        }.padding(.vertical,4)
    }
}

struct ReleaseDetail:View{
    // GitHub release bodies can contain Markdown punctuation escaped with
    // backslashes (for example \\*\\*bold\\*\\*). Remove the escape slash
    // before supported Markdown punctuation so MarkdownUI parses the syntax.
    private static func unescapeMarkdown(_ source:String)->String {
        let escapable = ["\\\\", "`", "*", "_", "{", "}", "[", "]", "(", ")", "#", "+", "-", ".", "!", ">"]
        return escapable.reduce(source) { text, character in
            text.replacingOccurrences(of: "\\\\" + character, with: character)
        }
    }

    let app:ReleaseApp
    @ObservedObject var model:CatalogModel
    @State private var installedVersion=""
    private var publisherKey: String? {
        guard let bundleID = app.bundleID else { return nil }
        let parts = bundleID.split(separator: ".")
        guard parts.count >= 2 else { return nil }
        return parts.prefix(2).joined(separator: ".")
    }

    private var publisherApps: [ReleaseApp] {
        guard let publisherKey else { return [] }
        return model.catalog.filter { candidate in
            guard let bundleID = candidate.bundleID, bundleID != app.bundleID else { return false }
            let parts = bundleID.split(separator: ".")
            return parts.count >= 2 && parts.prefix(2).joined(separator: ".") == publisherKey
        }.sorted { $0.appName.localizedCaseInsensitiveCompare($1.appName) == .orderedAscending }
    }

    var body: some View {
        GeometryReader { geometry in
            let useSidebar = geometry.size.width >= 700 && !publisherApps.isEmpty
            HStack(spacing: 0) {
                detailList(includePublisher: !useSidebar)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                if useSidebar {
                    Divider()
                    publisherPanel
                        .frame(width: min(280, geometry.size.width * 0.34))
                }
            }
        }
        .navigationTitle(app.appName)
        .navigationBarTitleDisplayMode(.inline)
    }

    @ViewBuilder
    private func detailList(includePublisher: Bool) -> some View {
        List {
            Section {
                HStack(spacing:12){
                    AsyncImage(url:(model.icon(for:app) ?? app.icon)?.browser_download_url){image in
                        image.resizable().scaledToFit()
                    }placeholder:{
                        Image(systemName:"app.fill").resizable().scaledToFit().padding(12).foregroundStyle(.secondary)
                    }
                    .frame(width:54,height:54)
                    .clipShape(RoundedRectangle(cornerRadius:13))
                    .background(.thinMaterial,in:RoundedRectangle(cornerRadius:13))
                    Text(app.appName).font(.headline)
                        .lineLimit(2)
                    Spacer(minLength:4)
                    if let ota=app.otaURL{InstallPill(url:ota)}
                }
                LabeledContent("Bundle ID",value:app.bundleID ?? "Unknown")
                LabeledContent("Signing",value:app.signingMode.capitalized)
                LabeledContent("Version",value:app.appVersion ?? app.tag_name)
                if let date=app.published_at{LabeledContent("Published",value:date)}
            }
            if includePublisher && !publisherApps.isEmpty {
                Section {
                    ForEach(publisherApps) { related in
                        NavigationLink(value: related.id) {
                            AppRow(app: related, icon: model.icon(for: related), trackedVersion: model.trackedVersion(related), updateAvailable: model.updateAvailable(related))
                        }
                    }
                } header: {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("More from this publisher")
                        if let publisherKey { Text(publisherKey).font(.caption).foregroundStyle(.secondary) }
                    }
                }
            }
            Section("Track this app"){
                if let saved=model.trackedVersion(app){LabeledContent("Installed version",value:saved);if model.hasUpdate(app){Label("Update available",systemImage:"arrow.up.circle.fill").foregroundStyle(.orange)};Button("Remove tracking",role:.destructive){model.untrack(app)}}
                else{TextField("Installed version (e.g. 1.2.3)",text:$installedVersion).textInputAutocapitalization(.never);Button("Save installed version"){model.track(app,installedVersion:installedVersion.trimmingCharacters(in:.whitespaces))}.disabled(installedVersion.trimmingCharacters(in:.whitespaces).isEmpty);Text("Tracking is stored locally.").font(.footnote).foregroundStyle(.secondary)}
            }
            Section("Install / Update"){
                if let ipa=app.ipa{Link("Download IPA",destination:ipa.browser_download_url)}
                Link("View release on GitHub",destination:app.html_url)
            }
            Section("Limitations"){Text("iOS cannot automatically enumerate all installed apps or silently replace app binaries. Tracking is manual. OTA installation may replace an existing app only when signing, bundle ID and provisioning are compatible.")}
            if let notes=app.body,!notes.isEmpty{Section("Release notes"){Markdown(Self.unescapeMarkdown(notes)).textSelection(.enabled)}}
        }
    }

    private var publisherPanel: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("More from this publisher").font(.headline)
                    if let publisherKey { Text(publisherKey).font(.caption).foregroundStyle(.secondary) }
                }
                ForEach(publisherApps) { related in
                    NavigationLink(value: related.id) {
                        AppRow(app: related, icon: model.icon(for: related), trackedVersion: model.trackedVersion(related), updateAvailable: model.updateAvailable(related))
                            .padding(10)
                            .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 14))
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(14)
        }
        .background(.regularMaterial)
    }
}
