package types

// currentTestCache supplies explicit current capabilities for handcrafted
// serialization fixtures. Production NewDatabase must not claim unbuilt facts.
func currentTestCache(db *Database) *Database {
	db.Semantics.ExternalBoundaryVersion = ExternalBoundaryFactsVersion
	db.Semantics.AuthorizationFactsVersion = AuthorizationFactsVersion
	db.Semantics.TransactionContextVersion = TransactionContextFactsVersion
	db.Workflows = &WorkflowInventory{Version: WorkflowFactsVersion, Graphs: []WorkflowGraph{}, Roots: []WorkflowRoot{}, Omissions: []WorkflowOmission{}}
	for _, c := range db.Contracts {
		if db.SourceFiles[c.SourceFile] == nil {
			db.AddSourceFile(&SourceFile{Path: c.SourceFile})
		}
		c.LinearizedBaseIDs = []string{c.ID}
		for _, f := range c.Functions {
			selector := f.Selector
			if selector == "" {
				selector = f.Name
			}
			id := MakeFunctionID(c.SourceFile, c.Name, selector)
			db.Semantics.SetFunctionEffects(id, &FunctionEffects{})
			db.Semantics.AuthorizationFacts = append(db.Semantics.AuthorizationFacts, &AuthorizationFact{FunctionID: id})
		}
	}
	return db
}
