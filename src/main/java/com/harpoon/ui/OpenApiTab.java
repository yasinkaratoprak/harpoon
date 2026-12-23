package com.harpoon.ui;

import com.harpoon.core.*;
import com.harpoon.interop.*;
import javafx.application.Platform;
import javafx.beans.property.*;
import javafx.scene.control.*;
import javafx.scene.control.cell.TextFieldTableCell;
import javafx.scene.layout.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Consumer;

/** Imported templates stay distinct from observations; all destinations require explicit buttons. */
final class OpenApiTab extends Tab {
    private record ParameterRow(OpenApiImporter.Parameter parameter,StringProperty value) { }
    private final TreeView<String> tree=new TreeView<>();
    private final Map<TreeItem<String>,OpenApiImporter.Operation> operations=new IdentityHashMap<>();
    private final TextField search=new TextField();
    private final ComboBox<String> server=new ComboBox<>();
    private final TableView<ParameterRow> parameters=new TableView<>();
    private final ComboBox<OpenApiImporter.RequestBody> content=new ComboBox<>();
    private final BodyPane body=new BodyPane(true),schema=new BodyPane(false),preview=new BodyPane(true);
    private final Label status=new Label("Import a document to prepare requests. Nothing is sent automatically.");
    private OpenApiImporter.Document document;
    private URI source;
    private OpenApiImporter.Operation current;
    private OpenApiResolver.Request generated;
    private long selectionVersion, inputVersion;
    /** The server filled in last by the tab itself, and the preview as it was built: anything else is the user's text. */
    private String automaticServer="",builtPreview="";
    private boolean rebuilding;
    private void invalidate() { generated = null; inputVersion++; }
    OpenApiTab(Engine engine,Consumer<Entry> requester,Consumer<Entry> fuzzer,Consumer<Entry> siteMap) {
        super("OpenAPI");setClosable(false);
        search.setPromptText("Search method, path, summary…");search.textProperty().addListener((o,old,value)->rebuild());
        tree.setShowRoot(false);tree.getSelectionModel().setSelectionMode(SelectionMode.MULTIPLE);
        tree.getSelectionModel().selectedItemProperty().addListener((o,old,item)->{if(!rebuilding)select(operations.get(item));});
        server.getEditor().textProperty().addListener((o,old,value)->invalidate());
        body.setOnRawEdited(value->invalidate());
        server.setEditable(true);server.setPromptText("Choose or enter an absolute server/base URL");server.setMaxWidth(Double.MAX_VALUE);
        content.setConverter(new javafx.util.StringConverter<>(){public String toString(OpenApiImporter.RequestBody value){return value==null?"":value.mediaType()+(value.required()?" (required)":"");}public OpenApiImporter.RequestBody fromString(String text){return null;}});
        content.valueProperty().addListener((o,old,value)->showBody(value));
        parameters.setPlaceholder(Ui.placeholder("Select an operation to edit its parameters."));
        parameters.setEditable(true);parameters.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        for(String label:List.of("Location","Name","Required","Value / example / default")) {
            TableColumn<ParameterRow,String> column=new TableColumn<>(label);
            column.setCellValueFactory(c->label.equals("Value / example / default")?c.getValue().value():new SimpleStringProperty(switch(label){case "Location"->c.getValue().parameter().location();case "Name"->c.getValue().parameter().name();default->c.getValue().parameter().required()?"yes":"no";}));
            if(label.startsWith("Value")){column.setCellFactory(TextFieldTableCell.forTableColumn());column.setOnEditCommit(e->e.getRowValue().value().set(e.getNewValue()));column.setPrefWidth(320);}else column.setPrefWidth(label.equals("Name")?180:90);
            parameters.getColumns().add(column);
        }
        body.hideViewModes();schema.hideViewModes();
        Button load=new Button("Import OpenAPI…");load.setOnAction(e->{var dialog=new OpenApiImportDialog(engine);if(getTabPane()!=null&&getTabPane().getScene()!=null)dialog.initOwner(getTabPane().getScene().getWindow());dialog.showAndWait().ifPresent(result->load(result.document(),result.source()));});
        Button build=new Button("Build request");build.setOnAction(e->generate());
        Button open=new Button("Open selected in Requester"),attack=new Button("Open selected in Fuzzer"),map=new Button("Send selected to Site Map");
        open.setOnAction(e->send(requester));attack.setOnAction(e->send(fuzzer));map.setOnAction(e->send(siteMap));
        FlowPane bar=new FlowPane(8,6,load,build,open,attack,map);bar.setPadding(new javafx.geometry.Insets(6));
        StackPane listed=Ui.withPlaceholder(tree,"No operations to show. Click Import OpenAPI… to load a document.");
        VBox left=new VBox(6,search,listed);VBox.setVgrow(listed,Priority.ALWAYS);
        BorderPane requestBody=new BorderPane(Ui.titled("Body example (editable; blank uses the declared example)",body));requestBody.setTop(content);
        TabPane detail=new TabPane(new Tab("Parameters",parameters),new Tab("Request body",requestBody),new Tab("Schema",Ui.titled("Declared body schema",schema)),new Tab("Request preview",Ui.titled("Editable request (not sent)",preview)));
        detail.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);
        VBox right=new VBox(6,Ui.labeled("Server/base URL:",server),detail);VBox.setVgrow(detail,Priority.ALWAYS);
        SplitPane split=new SplitPane(left,right);split.setDividerPositions(.32);
        status.setWrapText(true);status.setPadding(new javafx.geometry.Insets(6));BorderPane root=new BorderPane(split);root.setTop(bar);root.setBottom(status);setContent(root);
    }
    void load(OpenApiImporter.Document document,URI source) {
        this.document=document;this.source=source;select(null);
        // Another document is another target: a server typed for the last one must not get its requests.
        automaticServer="";server.getItems().clear();server.getEditor().setText("");
        rebuild();
        status.setText("Imported "+document.operations().size()+" operations; not seen in traffic. "+String.join(" ",document.warnings()));
    }
    /** Lists the matching operations; the current one keeps its edits, and is selected again when it is listed. */
    private void rebuild() {
        TreeItem<String> selected=null;operations.clear();TreeItem<String> root=new TreeItem<>("Operations");root.setExpanded(true);Map<String,TreeItem<String>> groups=new TreeMap<>();
        if(document!=null)for(var operation:document.operations()) {
            if(!operation.toString().toLowerCase(Locale.ROOT).contains(search.getText().toLowerCase(Locale.ROOT)))continue;
            String group=operation.pathTemplate().split("/",3).length>1?operation.pathTemplate().split("/",3)[1]:"/";
            var parent=groups.computeIfAbsent(group,key->{var item=new TreeItem<>("/"+key);item.setExpanded(true);return item;});
            TreeItem<String> item=new TreeItem<>(operation+" [imported, not seen]");parent.getChildren().add(item);operations.put(item,operation);if(operation==current)selected=item;
        }
        root.getChildren().addAll(groups.values());
        // A new root clears the selection, which would drop the parameter values and the preview of the current operation.
        rebuilding=true;
        try{tree.setRoot(root);if(selected!=null)tree.getSelectionModel().select(selected);}finally{rebuilding=false;}
    }
    private void select(OpenApiImporter.Operation operation) {
        current=operation;generated=null;long version=++selectionVersion;parameters.getItems().clear();preview.clear();builtPreview="";
        if(operation==null)return;
        Thread.ofVirtual().name("openapi-operation-view").start(()->{
            List<ParameterRow> rows=operation.parameters().stream().map(p->new ParameterRow(p,new SimpleStringProperty(p.example()==null?"":p.example().isTextual()?p.example().asText():Json.write(p.example())))).toList();
            List<String> servers=operation.servers().stream().map(OpenApiImporter.Server::url).map(url->{try{URI uri=URI.create(url);return !uri.isAbsolute()&&source!=null?source.resolve(uri).toString():url;}catch(IllegalArgumentException ex){return url;}}).toList();
            Platform.runLater(()->{if(version!=selectionVersion)return;rows.forEach(row->row.value().addListener((o,old,value)->invalidate()));parameters.getItems().setAll(rows);showServers(servers);content.getItems().setAll(operation.bodies());content.setValue(operation.bodies().isEmpty()?null:operation.bodies().getFirst());});
        });
    }
    /** A server the user typed or picked stays: replacing it could send requests meant for staging to production. */
    private void showServers(List<String> servers) {
        String shown=server.getEditor().getText();
        if(shown==null||shown.isBlank()||shown.equals(automaticServer))shown=automaticServer=servers.isEmpty()?(source==null?"":source.resolve("/").toString()):servers.getFirst();
        server.getItems().setAll(servers);server.getEditor().setText(shown);
    }
    private void showBody(OpenApiImporter.RequestBody value) {
        invalidate();
        long version=selectionVersion;
        if(value==null){body.clear();schema.clear();return;}
        Thread.ofVirtual().name("openapi-schema-view").start(()->{
            String schemaText=Json.writePretty(value.schema(),512*1024),example=value.example()==null?"":value.mediaType().contains("json")?Json.writeIndented(value.example()):value.example().isTextual()?value.example().asText():"";
            Platform.runLater(()->{if(version!=selectionVersion||content.getValue()!=value)return;schema.showPlain(Ui.clip(schemaText));body.showPlain(example);});
        });
    }
    private Map<String,String> values() {
        Map<String,String> out=new HashMap<>();for(var row:parameters.getItems())if(!row.value().get().isEmpty()||row.parameter().example()!=null)out.put(row.parameter().key(),row.value().get());return out;
    }
    private void generate() {
        if(current==null){status.setText("Select an operation leaf.");return;}
        var operation=current;String base=server.getEditor().getText();var values=values();var media=content.getValue();String text=body.rawText();long version=selectionVersion, inputs=inputVersion;
        Thread.ofVirtual().name("openapi-request-build").start(()->{
            try{var request=OpenApiResolver.resolve(operation,base,values,media,text.isEmpty()?null:text);var view=RawHttp.toView(request.wire(),false);Platform.runLater(()->{if(version!=selectionVersion||inputs!=inputVersion)return;generated=request;preview.showHeadAndBody(view.text(),view.bodyCharset());builtPreview=preview.rawText();status.setText(request.warnings().isEmpty()?"Request prepared; not sent.":String.join(" · ",request.warnings()));});}
            catch(RuntimeException ex){Platform.runLater(()->status.setText("Could not build request: "+Ui.message(ex)));}
        });
    }
    private void send(Consumer<Entry> destination) {
        var selected=tree.getSelectionModel().getSelectedItems().stream().map(operations::get).filter(Objects::nonNull).distinct().toList();
        if(selected.isEmpty()||selected.size()>100){status.setText("Select 1–100 operation leaves.");return;}
        String base=server.getEditor().getText();var values=values();var media=content.getValue();String text=body.rawText(),edited=preview.rawText();var active=current;var saved=generated;
        // The edits belong to inputs that changed since: a fresh request would drop them, the edited one would ignore the change.
        if(active!=null&&saved==null&&!edited.equals(builtPreview)){status.setText("The preview is outdated; build the request again. That replaces your edits in the preview, so copy what you need first.");return;}
        Thread.ofVirtual().name("openapi-request-templates").start(()->{
            try{
                List<Entry> entries=new ArrayList<>();
                for(var operation:selected){
                    var resolved=operation==active&&saved!=null&&selected.size()==1?saved:OpenApiResolver.resolve(operation,base,values,operation==active?media:operation.bodies().isEmpty()?null:operation.bodies().getFirst(),operation==active&&!text.isEmpty()?text:null);
                    Entry entry=resolved.entry();
                    if(operation==active&&saved!=null&&selected.size()==1){byte[] wire=RawHttp.fromView(edited,StandardCharsets.UTF_8,false);String[] first=RawHttp.firstLine(wire).split(" ",3);if(first.length!=3)throw new IllegalArgumentException("Invalid edited request");entry=new Entry(0,System.currentTimeMillis(),resolved.tls(),resolved.host(),resolved.port(),first[0],first[1],Entry.STATUS_IMPORTED,wire,null,0);}
                    entries.add(entry);
                }
                Platform.runLater(()->{entries.forEach(destination);status.setText("Prepared "+entries.size()+" imported requests; no traffic sent and scope unchanged.");});
            }catch(RuntimeException ex){Platform.runLater(()->status.setText("Could not prepare templates: "+Ui.message(ex)));}
        });
    }
}
