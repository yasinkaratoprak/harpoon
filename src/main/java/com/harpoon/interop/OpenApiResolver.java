package com.harpoon.interop;

import com.fasterxml.jackson.databind.JsonNode;
import com.harpoon.core.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;

/** Builds editable bytes only; no destination is contacted. Missing required data always remains marked. */
public final class OpenApiResolver {
    public record Request(String host,int port,boolean tls,String path,byte[] wire,List<String> warnings) {
        public Request { wire = wire.clone(); warnings = List.copyOf(warnings); }
        @Override public byte[] wire() { return wire.clone(); }
        public Entry entry() { return new Entry(0,System.currentTimeMillis(),tls,host,port,RawHttp.firstLine(wire).split(" ",2)[0],path,Entry.STATUS_IMPORTED,wire,null,0); }
    }
    private OpenApiResolver() { }
    public static Request resolve(OpenApiImporter.Operation operation,String server,Map<String,String> values,
                                  OpenApiImporter.RequestBody selectedBody,String bodyOverride) {
        URI base;
        try { base = URI.create(server.strip()); } catch (RuntimeException ex) { throw new IllegalArgumentException("Enter an absolute HTTP(S) server URL"); }
        if (base.getHost()==null || !Set.of("http","https").contains(base.getScheme()) || base.getRawUserInfo()!=null || base.getFragment()!=null)
            throw new IllegalArgumentException("Server URL must be absolute HTTP(S), without credentials or fragments");
        int port=base.getPort()<0?(base.getScheme().equals("https")?443:80):base.getPort();
        if(port<1||port>65535)throw new IllegalArgumentException("Invalid server port");
        List<String> warnings=new ArrayList<>(),query=new ArrayList<>(),cookies=new ArrayList<>();
        Map<String,String> paths=new HashMap<>(),headers=new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for(var p:operation.parameters()) {
            JsonNode value=values.containsKey(p.key())?value(values.get(p.key()),p.schema()):p.example();
            if(value==null && !p.required())continue;
            if(value==null){value=com.fasterxml.jackson.databind.node.TextNode.valueOf(marker(p.location(),p.name()));warnings.add("Fill required "+p.key());}
            try {
                switch(p.location()) {
                    case "path" -> paths.put(p.name(),path(p,value));
                    case "query" -> query.addAll(pairs(p,value,false));
                    case "cookie" -> cookies.addAll(pairs(p,value,true));
                    case "header" -> {
                        // The document names the header; the value may come from the user. Bad names are skipped, bad values refused.
                        if(!p.name().matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+") || Set.of("host","content-length","transfer-encoding","connection","cookie").contains(p.name().toLowerCase(Locale.ROOT))) {
                            warnings.add("Skipped reserved or invalid header parameter "+p.key());continue;
                        }
                        String text=joined(value,p.explode(),",",false);if(text.chars().anyMatch(c->c<32||c==127||c>255))throw new IllegalArgumentException("Invalid value for header "+p.name());
                        headers.put(p.name(),text);
                    }
                }
            } catch(UnsupportedOperationException ex) {
                warnings.add("Edit unsupported serialization manually: "+p.key());
                String placeholder=marker("EDIT",p.name());
                if(p.location().equals("path"))paths.put(p.name(),placeholder);
                else if(p.location().equals("query"))query.add(enc(p.name())+"="+placeholder);
                else if(p.location().equals("cookie"))cookies.add(enc(p.name())+"="+placeholder);
            }
        }
        Matcher matcher=Pattern.compile("\\{([^/{}]+)}").matcher(operation.pathTemplate());StringBuilder rendered=new StringBuilder();
        while(matcher.find()){String name=matcher.group(1),value=paths.get(name);if(value==null){value=marker("path",name);warnings.add("Fill required path:"+name);}matcher.appendReplacement(rendered,Matcher.quoteReplacement(value));}matcher.appendTail(rendered);
        String prefix=base.getRawPath()==null?"":base.getRawPath().replaceAll("/+$","");
        String path=prefix+literalPath(rendered.toString());
        if(base.getRawQuery()!=null&&!base.getRawQuery().isEmpty())query.add(0,base.getRawQuery());
        if(!query.isEmpty())path+="?"+String.join("&",query);
        byte[] body=new byte[0];
        if(selectedBody!=null) {
            if(selectedBody.mediaType().chars().anyMatch(c->c<32||c==127||c>255))throw new IllegalArgumentException("Invalid media type of the request body");
            String text=bodyOverride;
            if(text==null&&selectedBody.example()!=null) {
                JsonNode example=selectedBody.example();
                if(selectedBody.mediaType().equals("application/x-www-form-urlencoded")&&example.isObject()) {
                    List<String> fields=new ArrayList<>();example.properties().forEach(f->formField(fields,f.getKey(),f.getValue()));text=String.join("&",fields);
                } else text=selectedBody.mediaType().contains("json")?Json.writeIndented(example):example.isTextual()?example.asText():null;
            }
            if(text==null&&selectedBody.required()){text="__REQUIRED_REQUEST_BODY__";warnings.add("Fill required request body using the declared schema");}
            if(text!=null){body=text.getBytes(StandardCharsets.UTF_8);headers.put("Content-Type",selectedBody.mediaType());}
        }
        String host=base.getHost();if(host.startsWith("[")&&host.endsWith("]"))host=host.substring(1,host.length()-1);
        boolean tls=base.getScheme().equals("https");String authority=host.contains(":")?"["+host+"]":host;
        if(port!=(tls?443:80))authority+=":"+port;
        if(!cookies.isEmpty())headers.put("Cookie",String.join("; ",cookies));
        if(body.length>0||selectedBody!=null)headers.put("Content-Length",Integer.toString(body.length));
        StringBuilder head=new StringBuilder(operation.method()).append(' ').append(path).append(" HTTP/1.1\r\n");
        head.append("Host: ").append(authority).append("\r\n");
        headers.forEach((key,val)->head.append(key).append(": ").append(val).append("\r\n"));head.append("\r\n");
        byte[] start=head.toString().getBytes(StandardCharsets.ISO_8859_1);
        if(start.length+body.length>1024*1024)throw new IllegalArgumentException("Generated request exceeds 1 MiB");
        byte[] wire=Arrays.copyOf(start,start.length+body.length);System.arraycopy(body,0,wire,start.length,body.length);
        return new Request(host,port,tls,path,wire,warnings);
    }
    private static JsonNode value(String text,JsonNode schema) {
        // OpenAPI 3.1 may list types, usually ["array","null"]; a list that also allows a scalar keeps the text as typed.
        Set<String> types=new HashSet<>();
        if(schema.path("type").isArray())schema.path("type").forEach(type->types.add(type.asText()));else types.add(schema.path("type").asText());
        types.remove("null");
        if(!types.isEmpty()&&Set.of("array","object").containsAll(types))return text.isBlank()?null:Json.parse(text);
        return com.fasterxml.jackson.databind.node.TextNode.valueOf(text);
    }
    /** The default encoding of a form body is style=form with explode=true: an array repeats its field. */
    private static void formField(List<String> fields,String name,JsonNode value) {
        boolean list=value.isArray()&&value.valueStream().noneMatch(JsonNode::isContainerNode);
        if(list)value.forEach(item->fields.add(enc(name)+"="+enc(scalar(item))));
        else fields.add(enc(name)+"="+enc(scalar(value)));
    }
    private static String marker(String location,String name){return "__REQUIRED_"+location.toUpperCase(Locale.ROOT)+"_"+name.replaceAll("[^A-Za-z0-9_]","_")+"__";}
    private static String scalar(JsonNode value){return value.isTextual()?value.asText():Json.write(value);}
    private static List<String> elements(JsonNode value,boolean explode,boolean encode) {
        List<String> out=new ArrayList<>();
        if(value.isArray())for(JsonNode v:value){if(v.isContainerNode())throw new UnsupportedOperationException();out.add(encode?enc(scalar(v)):scalar(v));}
        else if(value.isObject())for(var f:value.properties()) {
            if(f.getValue().isContainerNode())throw new UnsupportedOperationException();String key=encode?enc(f.getKey()):f.getKey(),val=encode?enc(scalar(f.getValue())):scalar(f.getValue());
            if(explode)out.add(key+"="+val);else{out.add(key);out.add(val);}
        } else out.add(encode?enc(scalar(value)):scalar(value));return out;
    }
    private static String joined(JsonNode value,boolean explode,String separator,boolean encode){return String.join(separator,elements(value,explode,encode));}
    private static String path(OpenApiImporter.Parameter p,JsonNode value) {
        return switch(p.style()) {
            case "simple" -> joined(value,p.explode(),",",true);
            case "label" -> "."+joined(value,p.explode(),p.explode()?".":",",true);
            case "matrix" -> {
                if(p.explode()&&value.isArray())yield ";"+enc(p.name())+"="+String.join(";"+enc(p.name())+"=",elements(value,false,true));
                if(p.explode()&&value.isObject())yield ";"+joined(value,true,";",true);
                yield ";"+enc(p.name())+"="+joined(value,false,",",true);
            }
            default -> throw new UnsupportedOperationException();
        };
    }
    private static List<String> pairs(OpenApiImporter.Parameter p,JsonNode value,boolean cookie) {
        String name=enc(p.name());List<String> out=new ArrayList<>();
        if(p.style().equals("form")) {
            if(p.explode()&&value.isArray())for(String val:elements(value,false,true))out.add(name+"="+val);
            else if(p.explode()&&value.isObject())out.addAll(elements(value,true,true));
            else out.add(name+"="+joined(value,false,",",true));
        } else if(!cookie&&p.style().equals("deepObject")&&value.isObject()) {
            // explode defaults to false for every style but form and means nothing for deepObject, so documents omit it.
            for(var f:value.properties()){if(f.getValue().isContainerNode())throw new UnsupportedOperationException();out.add(name+"%5B"+enc(f.getKey())+"%5D="+enc(scalar(f.getValue())));}
        } else if(!cookie&&value.isArray()&&(p.style().equals("spaceDelimited")||p.style().equals("pipeDelimited")))
            out.add(name+"="+joined(value,false,p.style().equals("spaceDelimited")?"%20":"%7C",true));
        else throw new UnsupportedOperationException();return out;
    }
    public static String enc(String value) {return java.net.URLEncoder.encode(value,StandardCharsets.UTF_8).replace("+","%20").replace("*","%2A").replace("%7E","~");}
    private static String literalPath(String path) {
        StringBuilder out=new StringBuilder();
        for(int i=0;i<path.length();) {
            int code=path.codePointAt(i);String ch=new String(Character.toChars(code));
            if(code<128&&"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~!$&'()*+,;=:@/".indexOf(code)>=0)out.append(ch);
            else if(code=='%'&&i+2<path.length()&&path.substring(i+1,i+3).matches("[0-9A-Fa-f]{2}")){out.append(path,i,i+3);i+=3;continue;}
            else out.append(enc(ch));i+=Character.charCount(code);
        }return out.toString();
    }
}
