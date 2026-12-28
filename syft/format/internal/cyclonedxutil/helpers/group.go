package helpers

import "github.com/anchore/syft/syft/pkg"

func encodeGroup(p pkg.Package) string {
	if hasMetadata(p) {
		if metadata, ok := p.Metadata.(pkg.JavaArchive); ok {
			if metadata.Identity != nil {
				return metadata.Identity.GroupID
			}
			if metadata.PomProperties != nil {
				return metadata.PomProperties.GroupID
			}
		}
	}
	return ""
}

func decodeGroup(group string, metadata any) {
	if meta, ok := metadata.(*pkg.JavaArchive); ok && meta.Identity == nil {
		if meta.PomProperties == nil {
			meta.PomProperties = &pkg.JavaPomProperties{}
		}
		meta.PomProperties.GroupID = group
	}
}
