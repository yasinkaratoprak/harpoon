package com.harpoon.ui;

import com.harpoon.core.Engine;
import com.harpoon.interop.*;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.FileChooser;
import java.net.URI;
import java.nio.file.Path;
import java.util.concurrent.*;

/** Only clicking Import may fetch a URL; selecting or loading operations is entirely offline. */
final class OpenApiImportDialog extends Dialog<OpenApiImportDialog.Imported> {
    record Imported(OpenApiImporter.Document document,URI source) { }
    private CompletableFuture<?> pending;
    OpenApiImportDialog(Engine engine) {
        setTitle("Import OpenAPI…");setHeaderText("OpenAPI 3.0 / 3.1 · JSON or YAML · import never scans or sends operations");
        var kind=new ComboBox<>(FXCollections.observableArrayList("File","URL"));kind.setValue("File");
        TextField location=new TextField();location.setPromptText("Document file path or explicit HTTP(S) URL");location.setPrefColumnCount(40);
        Button browse=new Button("Browse…");browse.setOnAction(e->{FileChooser chooser=new FileChooser();chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("OpenAPI JSON/YAML","*.json","*.yaml","*.yml"));var file=chooser.showOpenDialog(getOwner());if(file!=null){kind.setValue("File");location.setText(file.getAbsolutePath());}});
        Label status=new Label("URL fetches check Scope Guard and do not follow redirects or external references.");status.setWrapText(true);
        VBox box=new VBox(10,new FlowPane(8,6,kind,browse),location,status);box.setPadding(new javafx.geometry.Insets(10));
        getDialogPane().setContent(box);getDialogPane().getButtonTypes().addAll(ButtonType.OK,ButtonType.CANCEL);
        ((Button)getDialogPane().lookupButton(ButtonType.OK)).setText("Import");
        setResultConverter(button->null); // Without one JavaFX returns the Cancel button itself as the "document"; Import sets its own result.
        getDialogPane().lookupButton(ButtonType.OK).addEventFilter(javafx.event.ActionEvent.ACTION,e->{
            e.consume();if(pending!=null&&!pending.isDone())return;
            String input=location.getText().strip();boolean url=kind.getValue().equals("URL");URI source;
            try{source=url?URI.create(input):null;}catch(IllegalArgumentException ex){status.setText("Invalid document URL.");return;}
            getDialogPane().lookupButton(ButtonType.OK).setDisable(true);status.setText("Reading and parsing document…");
            CompletableFuture<OpenApiImporter.Document> task;
            if(url)task=OpenApiFetch.fetch(source,engine.scopeGuard);
            else {task=new CompletableFuture<>();Thread.ofVirtual().name("openapi-file-import").start(()->{try{task.complete(OpenApiImporter.read(Path.of(input)));}catch(Exception ex){task.completeExceptionally(ex);}});}
            pending=task;
            task.whenComplete((document,error)->Platform.runLater(()->{
                if(!isShowing())return;
                getDialogPane().lookupButton(ButtonType.OK).setDisable(false);
                if(error!=null){Throwable cause=error;while(cause instanceof CompletionException&&cause.getCause()!=null)cause=cause.getCause();status.setText(cause instanceof com.harpoon.core.ScopeGuard.BlockedException?cause.getMessage():"Could not import document: "+(cause instanceof IllegalArgumentException?cause.getMessage():"file, network or size limit error"));}
                else{setResult(new Imported(document,source));close();}
            }));
        });
        setOnHidden(e->{if(pending!=null&&!pending.isDone())pending.cancel(true);});
    }
}
