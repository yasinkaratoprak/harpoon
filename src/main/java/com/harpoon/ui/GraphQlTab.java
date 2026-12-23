package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.core.Entry;
import com.harpoon.core.RawHttp;
import com.harpoon.graphql.*;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.scene.control.*;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/** Local schema browser and explicit, cancellable network actions. */
final class GraphQlTab extends Tab {
    record Node(String label, String operation, List<String> path) {
        @Override public String toString() { return label; }
    }
    private final Engine engine;
    private final GraphQlSchemaStore store;
    private final Consumer<Entry> toRequester;
    private final Consumer<Entry> toFuzzer;
    private final Label endpointLabel=new Label("Select a request in History or Requester → GraphQL.");
    private final Label status=new Label();
    private final ComboBox<GraphQlSchemaStore.Saved> saved=new ComboBox<>();
    private final TextField search=new TextField();
    private final TreeView<Node> tree=new TreeView<>();
    private final ComboBox<String> operation=new ComboBox<>(FXCollections.observableArrayList("query","mutation"));
    private final Spinner<Integer> count=new Spinner<>(1,20,5);
    private final CheckBox batch=new CheckBox("JSON batch draft");
    private final BodyPane draft=new BodyPane(true);
    private final BodyPane response=new BodyPane(false);
    private final BodyPane sentRequest=new BodyPane(false);
    private final Button introspect=new Button("Run introspection");
    private final Button probe=new Button("Run alias probe");
    private final Button cancel=new Button("Cancel");
    private final AtomicReference<GraphQlTransport> transport=new AtomicReference<>();
    private final GraphQlClient.RateGate rateGate=new GraphQlClient.RateGate();
    private Entry source;
    private GraphQlEndpoint endpoint;
    private GraphQlSchema schema;
    private Thread worker;
    private volatile long jobId;
    private long treeId;
    private long nextRun;
    private boolean hasDraft;

    GraphQlTab(Engine engine,Path project,Consumer<Entry> toRequester,Consumer<Entry> toFuzzer) {
        super("GraphQL");
        setClosable(false);
        this.engine=engine; this.store=new GraphQlSchemaStore(project);
        this.toRequester=toRequester; this.toFuzzer=toFuzzer;
        endpointLabel.setWrapText(true); status.setWrapText(true);
        search.setPromptText("Search schema types, fields, arguments or enums");
        search.textProperty().addListener((o,a,b) -> refreshTree());
        tree.setShowRoot(false);
        tree.getSelectionModel().setSelectionMode(SelectionMode.MULTIPLE);

        operation.setValue("query");
        count.setPrefWidth(80);
        introspect.setOnAction(e -> runNetwork(false));
        probe.setOnAction(e -> runNetwork(true));
        cancel.setOnAction(e -> cancelWork());
        Button load=new Button("Open saved");
        load.setOnAction(e -> {
            var selected=saved.getValue();
            if (selected==null) { status.setText("Select a saved schema."); return; }
            cancelWork();
            start("Opening saved schema…",() -> store.load(selected.id()),value -> {
                source=null; endpoint=selected.endpoint(); schema=value;
                endpointLabel.setText(endpoint.display()+" — fetched "+selected.fetchedAt());
                hasDraft=false; draft.clear(); refreshTree();
                status.setText("Saved schema opened. Credentials and URL query parameters are not stored.");
            });
        });
        Button remove=new Button("Delete saved");
        remove.setOnAction(e -> {
            var selected=saved.getValue();
            if (selected!=null) start("Deleting saved schema…",() -> { store.delete(selected.id()); return store.list(); },items -> saved.getItems().setAll(items));
        });
        saved.setPrefWidth(380);
        saved.setMaxWidth(380);
        FlowPane savedBar=bar(saved,load,remove);
        FlowPane actions=bar(introspect,probe,Ui.labeled("Copies:",count),cancel);
        Button build=new Button("Build query/mutation draft");
        build.setOnAction(e -> buildDraft());
        Button repeat=new Button("Send to Requester");
        repeat.setOnAction(e -> transfer(toRequester));
        Button intrude=new Button("Send to Fuzzer");
        intrude.setOnAction(e -> transfer(toFuzzer));
        FlowPane builder=bar(operation,batch,build,repeat,intrude);
        Label help=new Label("Select fields under Query or Mutation (Ctrl/Cmd-click for multiple). Draft variables are null placeholders: review before sending. Alias probe sends two read-only requests, up to 20 __typename aliases, at most 2 requests/second. Schema type list shows the first 200 matches; use search to narrow.");
        help.setWrapText(true);
        VBox top=new VBox(6,endpointLabel,savedBar,actions,builder,help,status);
        top.setPadding(new Insets(6));
        javafx.scene.layout.StackPane fields=Ui.withPlaceholder(tree,"No schema yet. Run introspection or load a schema.");
        VBox browser=new VBox(6,search,fields);
        javafx.scene.layout.VBox.setVgrow(fields,javafx.scene.layout.Priority.ALWAYS);
        TabPane editors=new TabPane(new Tab("Request draft",draft.container()),new Tab("Last request",sentRequest.container()),new Tab("Last response",response.container()));
        editors.getTabs().forEach(t -> t.setClosable(false));
        SplitPane panes=new SplitPane(browser,editors);
        panes.setOrientation(Orientation.HORIZONTAL);
        panes.setDividerPositions(.45);
        BorderPane root=new BorderPane(panes);
        root.setTop(top);
        setContent(root);
        busy(false);
        Thread.ofVirtual().start(() -> {
            try {
                var items=store.list();
                Platform.runLater(() -> saved.getItems().setAll(items));
            } catch (Exception e) { Platform.runLater(() -> status.setText("Unable to load saved schemas.")); }
        });
    }
    private static FlowPane bar(javafx.scene.Node... nodes) {
        FlowPane pane=new FlowPane(8,6,nodes);
        for (var node:nodes) if (node instanceof Region region && !(node instanceof ComboBox<?>)) region.setMinWidth(Region.USE_PREF_SIZE);
        return pane;
    }
    void open(Entry entry) {
        cancelWork();
        try {
            endpoint=GraphQlEndpoint.from(entry); source=entry; schema=null; hasDraft=false;
            draft.clear(); response.clear(); sentRequest.clear(); tree.setRoot(null);
            endpointLabel.setText(endpoint.display());
            status.setText("Endpoint selected. No request sent. Introspection requires confirmation and explicit scope.");
        } catch (IllegalArgumentException e) { endpoint=null; source=null; status.setText("Invalid endpoint request."); }
    }
    private void runNetwork(boolean alias) {
        if (worker!=null) return;
        if (endpoint==null) { status.setText("Select an endpoint first."); return; }
        if (!engine.scope.contains(endpoint.host())) { status.setText("Endpoint is outside scope. Add its host in Scope first."); return; }
        if (System.nanoTime()<nextRun) { status.setText("Wait briefly before another operation."); return; }
        GraphQlEndpoint target=endpoint; Entry template=source; int copies=count.getValue();
        Alert confirm=Ui.alert(Alert.AlertType.CONFIRMATION,
                (alias ? "Send a __typename baseline and "+copies+" aliases" : "Send one schema introspection request")
                        +" to "+target.display()+"? Authentication headers from the selected request are used.",ButtonType.OK,ButtonType.CANCEL);
        confirm.setHeaderText(alias ? "Run informational alias probe" : "Run introspection");
        if (confirm.showAndWait().orElse(ButtonType.CANCEL)!=ButtonType.OK) return;
        nextRun=System.nanoTime()+500_000_000L;
        long token=jobId+1;
        start(alias ? "Running alias probe…" : "Fetching schema…",() -> {
            GraphQlTransport connection=new GraphQlTransport(engine.upstreamProxy(),engine.scopeGuard,engine.upstream.tlsContexts());
            try (connection) {
                if (Thread.currentThread().isInterrupted() || token!=jobId || !transport.compareAndSet(null,connection)) throw new InterruptedException();
                GraphQlClient client=new GraphQlClient(connection,engine.scope,entry -> {
                    var requestView=RawHttp.toView(entry.request(),false);
                    var responseView=RawHttp.toView(entry.response(),true);
                    Platform.runLater(() -> {
                        if (token==jobId) {
                            sentRequest.showHeadAndBody(requestView.text(),requestView.bodyCharset());
                            response.showView(responseView);
                        }
                    });
                },rateGate);
                if (alias) return new Result(null,null,client.probe(target,template,copies).summary(),null);
                GraphQlSchema fetched=client.introspect(target,template);
                if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
                var snapshot=store.save(target,Instant.now(),fetched);
                return new Result(fetched,snapshot,"Schema saved locally. Select operation fields to build a draft.",store.list());
            } finally { transport.compareAndSet(connection,null); }
        },result -> {
            if (result.schema()!=null) { schema=result.schema(); refreshTree(); }
            if (result.saved()!=null) { saved.getItems().setAll(result.saved()); saved.setValue(result.snapshot()); }
            status.setText(result.message());
        });
    }
    private record Result(GraphQlSchema schema,GraphQlSchemaStore.Saved snapshot,String message,List<GraphQlSchemaStore.Saved> saved) { }
    private <T> void start(String message,Callable<T> task,Consumer<T> success) {
        if (worker!=null) { status.setText("An operation is already running."); return; }
        long token=++jobId;
        busy(true); status.setText(message);
        worker=Thread.ofVirtual().unstarted(() -> {
            try {
                T value=task.call();
                Platform.runLater(() -> { if (token==jobId) { worker=null; busy(false); success.accept(value); } });
            } catch (Exception error) {
                Platform.runLater(() -> {
                    if (token!=jobId) return;
                    worker=null; busy(false);
                    status.setText(error instanceof IllegalArgumentException ? error.getMessage()
                            : "GraphQL operation failed or was cancelled. Check endpoint, connectivity and authentication.");
                });
            }
        });
        worker.start();
    }
    void cancelWork() {
        ++jobId;
        if (worker!=null) { worker.interrupt(); worker=null; }
        var active=transport.getAndSet(null);
        if (active!=null) active.close();
        busy(false); status.setText("Cancelled. No further requests will be sent.");
    }
    private void busy(boolean value) { introspect.setDisable(value); probe.setDisable(value); cancel.setDisable(!value); }
    private void buildDraft() {
        if (schema==null || endpoint==null) { status.setText("Open a schema first."); return; }
        String op=operation.getValue();
        List<List<String>> paths=tree.getSelectionModel().getSelectedItems().stream().map(TreeItem::getValue)
                .filter(n -> n.operation().equals(op) && !n.path().isEmpty()).map(Node::path).toList();
        GraphQlSchema snapshot=schema; GraphQlEndpoint target=endpoint; Entry template=source;
        boolean batched=batch.isSelected(); int copies=count.getValue();
        start("Building draft…",() -> {
            var query=GraphQlQueryBuilder.build(snapshot,op,paths);
            return target.draft(batched ? GraphQlQueryBuilder.batch(query,copies) : query.payload(),template);
        },entry -> {
            draft.showHeadAndBody(RawHttp.toView(entry.request(),false).text(),StandardCharsets.UTF_8);
            hasDraft=true;
            status.setText("Draft ready. Replace null variables and review "+op+" behavior in Requester/Fuzzer. Nothing has been sent.");
        });
    }
    private void transfer(Consumer<Entry> destination) {
        if (!hasDraft || endpoint==null) { status.setText("Build a draft first."); return; }
        byte[] wire=RawHttp.fromView(draft.rawText(),StandardCharsets.UTF_8);
        destination.accept(new Entry(0,System.currentTimeMillis(),endpoint.tls(),endpoint.host(),endpoint.port(),"POST",endpoint.path(),0,wire,null,0));
    }
    private void refreshTree() {
        GraphQlSchema snapshot=schema;
        long token=++treeId;
        if (snapshot==null) return;
        String query=search.getText().strip().toLowerCase(Locale.ROOT);
        Thread.ofVirtual().start(() -> {
            TreeItem<Node> root=new TreeItem<>(new Node("Schema","",List.of()));
            root.getChildren().add(operationTree(snapshot,"query",query));
            if (snapshot.mutationType()!=null) root.getChildren().add(operationTree(snapshot,"mutation",query));
            TreeItem<Node> definitions=new TreeItem<>(new Node("Types (first 200 matches)","",List.of()));
            snapshot.types().values().stream().filter(t -> !t.name().startsWith("__") && matches(t,query)).limit(200).forEach(type -> {
                TreeItem<Node> item=new TreeItem<>(new Node(type.name()+" — "+type.kind(),"",List.of()));
                for (var field:type.fields().stream().filter(f -> query.isEmpty() || type.name().toLowerCase(Locale.ROOT).contains(query) || f.toString().toLowerCase(Locale.ROOT).contains(query)).limit(100).toList()) {
                    TreeItem<Node> f=new TreeItem<>(new Node(field.name()+": "+field.type().syntax(),"",List.of()));
                    for (var arg:field.args().stream().limit(50).toList()) f.getChildren().add(new TreeItem<>(new Node(arg.name()+": "+arg.type().syntax(),"",List.of())));
                    item.getChildren().add(f);
                }
                for (var arg:type.inputFields().stream().limit(100).toList()) item.getChildren().add(new TreeItem<>(new Node(arg.name()+": "+arg.type().syntax(),"",List.of())));
                for (String value:type.enumValues().stream().limit(100).toList()) item.getChildren().add(new TreeItem<>(new Node(value,"",List.of())));
                definitions.getChildren().add(item);
            });
            root.getChildren().add(definitions);
            Platform.runLater(() -> { if (token==treeId && schema==snapshot) tree.setRoot(root); });
        });
    }
    private static boolean matches(GraphQlSchema.Type type,String query) {
        return query.isEmpty() || (type.name()+" "+type.description()+" "+type.fields()+" "+type.inputFields()+" "+type.enumValues()).toLowerCase(Locale.ROOT).contains(query);
    }
    static TreeItem<Node> operationTree(GraphQlSchema schema,String op,String filter) {
        TreeItem<Node> item=new TreeItem<>(new Node(op.equals("query") ? "Query selections" : "Mutation selections",op,List.of()));
        item.setExpanded(true);
        addFields(item,schema,schema.root(op),op,List.of(),filter,0,new int[]{5000});
        return item;
    }
    private static void addFields(TreeItem<Node> parent,GraphQlSchema schema,GraphQlSchema.Type type,String op,
                                  List<String> path,String filter,int depth,int[] budget) {
        List<Runnable> below=new ArrayList<>();
        for (var field:type.fields()) {
            if (depth>0 && budget[0]--<=0) break;     // the operations themselves are always listed
            if (depth==0 && !filter.isEmpty() && !(field.toString()+" "+type.name()).toLowerCase(Locale.ROOT).contains(filter)) continue;
            List<String> selected=new ArrayList<>(path); selected.add(field.name());
            TreeItem<Node> item=new TreeItem<>(new Node(field.name()+": "+field.type().syntax(),op,List.copyOf(selected)));
            for (var arg:field.args().stream().limit(50).toList()) item.getChildren().add(new TreeItem<>(new Node("arg "+arg.name()+": "+arg.type().syntax(),"",List.of())));
            var target=schema.types().get(field.type().namedType());
            parent.getChildren().add(item);
            if (target==null || depth>=2) continue;
            if (depth>0) { addFields(item,schema,target,op,selected,"",depth+1,budget); continue; }
            int before=below.size();
            below.add(() -> {     // an equal share of what is left for each operation, so that the first does not use it all
                int[] share={budget[0]/(below.size()-before)}; int given=share[0];
                addFields(item,schema,target,op,selected,"",1,share);
                budget[0]-=given-Math.max(0,share[0]);
            });
        }
        below.forEach(Runnable::run);
    }
}
