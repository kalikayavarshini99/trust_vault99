package com.trustvault.vault;

import com.mongodb.client.gridfs.model.GridFSFile;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.gridfs.GridFsResource;
import org.springframework.data.mongodb.gridfs.GridFsTemplate;
import org.springframework.stereotype.Component;

/**
 * Private GridFS wrapper for bucket "vault". Never exposes public URLs.
 */
@Component
public class FileStore {

    private final GridFsTemplate gridFsTemplate;

    public FileStore(GridFsTemplate gridFsTemplate) {
        this.gridFsTemplate = gridFsTemplate;
    }

    public ObjectId store(byte[] content, String fileName, String contentType) {
        try (InputStream stream = new ByteArrayInputStream(content)) {
            return gridFsTemplate.store(stream, fileName, contentType);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to store file bytes in GridFS", ex);
        }
    }

    public InputStream openStream(ObjectId gridFsId) throws IOException {
        GridFSFile file = gridFsTemplate.findOne(Query.query(Criteria.where("_id").is(gridFsId)));
        if (file == null) {
            throw new IllegalStateException("GridFS object missing for stored document");
        }
        GridFsResource resource = gridFsTemplate.getResource(file);
        return resource.getInputStream();
    }

    public void delete(ObjectId gridFsId) {
        if (gridFsId != null) {
            gridFsTemplate.delete(Query.query(Criteria.where("_id").is(gridFsId)));
        }
    }
}
