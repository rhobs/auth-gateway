package gateway

import (
	"fmt"
	"slices"
	"strings"

	gatewayapi "github.com/rhobs/auth-gateway/pkg/api"
)

func resolveServerAccess(c *resolvedConfig, index int) error {
	server := &c.servers[index]
	field := fmt.Sprintf("servers[%d]", index)
	if server.TLSConfig != nil && server.TLSConfig.MTLS != nil {
		name := server.TLSConfig.MTLS.Authenticator
		authenticator, ok := c.authenticatorIndex[name]
		if !ok || authenticator.MTLS == nil {
			return fmt.Errorf("%s.tls_config.mtls.authenticator must reference an mTLS authenticator", field)
		}
		server.mtls = authenticator
	}
	apiKeyHeader := ""
	if c.apiKey.APIKey != nil {
		apiKeyHeader = c.apiKey.APIKey.Header
	}
	used := make(map[string]bool)
	for i := range server.APIs {
		binding := &server.APIs[i]
		bindingField := fmt.Sprintf("%s.apis[%d]", field, i)
		resolved := resolvedAPIBinding{APIBinding: binding, index: i, api: c.apiIndex[binding.Name]}
		if binding.Public {
			if binding.Access != nil || server.usesMTLS() {
				return fmt.Errorf("%s.public cannot be combined with access or server mTLS", bindingField)
			}
			if err := validatePublicAPIForwarding(bindingField, resolved.api); err != nil {
				return err
			}
		} else if len(binding.Access) == 0 {
			return fmt.Errorf("%s.access must contain at least one entry (or set public: true)", bindingField)
		}
		labels := make(map[string]bool)
		for j := range binding.Access {
			entry := &binding.Access[j]
			entryField := fmt.Sprintf("%s.access[%d]", bindingField, j)
			if err := validateAccessMatch(entryField, *entry, apiKeyHeader); err != nil {
				return err
			}
			label := entry.Name + entry.Tenant
			if labels[label] {
				return fmt.Errorf("%s duplicates access label %q", entryField, label)
			}
			labels[label] = true
			for previous := range binding.Access[:j] {
				if credentialSelectorsDisjoint(binding.Access[previous].Match, entry.Match, apiKeyHeader) {
					continue
				}
				if accessMatchesOverlap(binding.Access[previous].Match, entry.Match) {
					return fmt.Errorf("%s.match overlaps access[%d]", entryField, previous)
				}
				if tenantHeadersOverlap(binding.Access[previous].Match, entry.Match) {
					return fmt.Errorf("%s.match overlaps tenant values in access[%d]", entryField, previous)
				}
			}
			selected, err := resolveAccessAuthenticators(c.authenticatorIndex, *server, entry.Authentication, entry.Authorization.ExtAuthz != nil, entryField)
			if err != nil {
				return err
			}
			access := resolvedAccess{Access: entry, id: fmt.Sprintf("server-%d-api-%d-access-%d", index, i, j), authenticators: selected}
			if err := validateAccessGrants(entryField, access); err != nil {
				return err
			}
			if err := validateExtAuthzAccess(entryField, access, c.extAuthzIndex); err != nil {
				return err
			}
			if err := validateAPIFixedAttributeCollisions(entryField, resolved.api, access, c.extAuthzIndex); err != nil {
				return err
			}
			if err := validateAccessForwarding(entryField, resolved.api, access, c.extAuthzIndex); err != nil {
				return err
			}
			for _, authenticator := range selected {
				if !used[authenticator.Name] {
					server.authenticators = append(server.authenticators, authenticator)
					used[authenticator.Name] = true
				}
				server.hasJWT = server.hasJWT || authenticatorJWT(authenticator) != nil
				server.hasAPIKey = server.hasAPIKey || authenticator.APIKey != nil
			}
			if err := resolveOIDCAccess(server, &access, entryField, index); err != nil {
				return err
			}
			resolved.access = append(resolved.access, access)
		}
		server.bindings = append(server.bindings, resolved)
	}
	return nil
}

func resolveAccessAuthenticators(known map[string]gatewayapi.Authenticator, server resolvedServer, authentication *gatewayapi.Authentication, external bool, field string) ([]gatewayapi.Authenticator, error) {
	if server.usesMTLS() {
		if authentication != nil {
			return nil, fmt.Errorf("%s.authentication is forbidden on a dedicated mTLS server", field)
		}
		return []gatewayapi.Authenticator{server.mtls}, nil
	}
	if authentication == nil && external {
		return nil, nil
	}
	types := 0
	if authentication != nil {
		for _, present := range []bool{authentication.JWT != nil, authentication.APIKey != nil, authentication.OIDC != nil} {
			if present {
				types++
			}
		}
	}
	if types != 1 {
		return nil, fmt.Errorf("%s.authentication must select exactly one of jwt, oidc, or api_key", field)
	}
	var names []string
	if authentication.JWT != nil {
		names = authentication.JWT.Providers
		field += ".authentication.jwt.providers"
	} else if authentication.OIDC != nil {
		names = []string{authentication.OIDC.Authenticator}
		field += ".authentication.oidc.authenticator"
	} else {
		names = []string{authentication.APIKey.Authenticator}
		field += ".authentication.api_key.authenticator"
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%s must not be empty", field)
	}
	if err := validateUniqueReferences(field, names, known); err != nil {
		return nil, err
	}
	var selected []gatewayapi.Authenticator
	for _, name := range names {
		authenticator := known[name]
		if authentication.JWT != nil && authenticator.JWT == nil || authentication.APIKey != nil && authenticator.APIKey == nil || authentication.OIDC != nil && authenticator.OIDC == nil {
			return nil, fmt.Errorf("%s references authenticator %q of the wrong type", field, name)
		}
		selected = append(selected, authenticator)
	}
	if err := validateUniqueIssuerBindings(field, names, known); err != nil {
		return nil, err
	}
	return selected, nil
}

func validateAccessMatch(field string, entry gatewayapi.Access, apiKeyHeader string) error {
	if (entry.Tenant == "") == (entry.Name == "") {
		return fmt.Errorf("%s must set exactly one of tenant or name", field)
	}
	if entry.Name != "" {
		if err := validateGatewayName(field, entry.Name); err != nil {
			return err
		}
	} else if !validCredentialText(entry.Tenant) || strings.Contains(entry.Tenant, ",") {
		return fmt.Errorf("%s.tenant must be a nonempty single value", field)
	}
	seen := make(map[string]bool)
	for index, condition := range entry.Match.Headers {
		header := condition.Name
		conditionField := fmt.Sprintf("%s.match.headers[%d]", field, index)
		lower := strings.ToLower(header)
		isAPIKeyHeader := apiKeyHeader != "" && strings.EqualFold(header, apiKeyHeader)
		credentialHeader := lower == authorizationHeaderName || isAPIKeyHeader
		reserved := forbiddenIdentityHeader(lower) || isAPIKeyHeader
		allowCredentialPresence := credentialHeader && condition.Expression == gatewayapi.ExpressionPresent
		if !validHeaderFieldName(header) || strings.Contains(header, "_") ||
			reserved && !allowCredentialPresence {
			return fmt.Errorf("%s contains unsafe header %q", conditionField, header)
		}
		if lower == authorizationHeaderName && (entry.Authentication == nil || entry.Authentication.JWT == nil) {
			return fmt.Errorf("%s Authorization presence requires JWT authentication", conditionField)
		}
		if isAPIKeyHeader && (entry.Authentication == nil || entry.Authentication.APIKey == nil) {
			return fmt.Errorf("%s API-key header presence requires API-key authentication", conditionField)
		}
		if seen[lower] {
			return fmt.Errorf("%s duplicates header %q ignoring case", conditionField, header)
		}
		seen[lower] = true
		if err := validateMatchExpression(conditionField, condition, false); err != nil {
			return err
		}
		for _, value := range matchValues(condition) {
			if strings.Contains(value, ",") {
				return fmt.Errorf("%s.value must not contain commas", conditionField)
			}
		}
	}
	return nil
}

func validateMatchExpression(field string, condition gatewayapi.MatchExpression, allowAttribute bool) error {
	allowed := []string{gatewayapi.ExpressionEquals, gatewayapi.ExpressionIn, gatewayapi.ExpressionPresent}
	if allowAttribute {
		allowed = []string{gatewayapi.ExpressionEquals, gatewayapi.ExpressionIn, gatewayapi.ExpressionNonempty, gatewayapi.ExpressionHas, gatewayapi.ExpressionHasOneOf}
	}
	if !slices.Contains(allowed, condition.Expression) {
		return fmt.Errorf("%s.expression must be one of %s", field, strings.Join(allowed, ", "))
	}
	if condition.Expression == gatewayapi.ExpressionPresent || condition.Expression == gatewayapi.ExpressionNonempty {
		if condition.Value != nil || condition.ValueFrom != nil {
			return fmt.Errorf("%s.value and value_from must be omitted for %s", field, condition.Expression)
		}
		return nil
	}
	if condition.ValueFrom != nil {
		if condition.Value != nil {
			return fmt.Errorf("%s must set exactly one of value or value_from", field)
		}
		if !allowAttribute || condition.Expression != gatewayapi.ExpressionEquals {
			return fmt.Errorf("%s.value_from is only valid for attribute equals", field)
		}
		return validateAttributeReference(field+".value_from", *condition.ValueFrom)
	}
	value := condition.Value
	if condition.Expression == gatewayapi.ExpressionEquals || condition.Expression == gatewayapi.ExpressionHas {
		if value == nil || value.IsList || len(value.Items) != 0 || !validCredentialText(value.Text) {
			return fmt.Errorf("%s.value must be a nonempty string without controls", field)
		}
		return nil
	}
	if value == nil || !value.IsList || value.Text != "" || len(value.Items) == 0 {
		return fmt.Errorf("%s.value must be a nonempty list of strings", field)
	}
	seen := make(map[string]bool)
	for _, item := range value.Items {
		if !validCredentialText(item) || seen[item] {
			return fmt.Errorf("%s.value must contain distinct nonempty strings without controls", field)
		}
		seen[item] = true
	}
	return nil
}

func validateAttributeReference(field string, source gatewayapi.SourceReference) error {
	if source.Kind() != "attribute" || !attributeNamePattern.MatchString(source.Scalar()) {
		return fmt.Errorf("%s.attribute must reference a valid attribute name and be the only source", field)
	}
	return nil
}

func matchValues(condition gatewayapi.MatchExpression) []string {
	if condition.Value == nil {
		return nil
	}
	if condition.Value.IsList {
		return condition.Value.Items
	}
	return []string{condition.Value.Text}
}

func credentialSelectorsDisjoint(first, second gatewayapi.AccessMatch, apiKeyHeader string) bool {
	if apiKeyHeader == "" {
		return false
	}
	// The first HTTP filter rejects requests carrying both credential headers.
	return accessHasPresentHeader(first, authorizationHeaderName) && accessHasPresentHeader(second, apiKeyHeader) ||
		accessHasPresentHeader(first, apiKeyHeader) && accessHasPresentHeader(second, authorizationHeaderName)
}

func accessHasPresentHeader(match gatewayapi.AccessMatch, header string) bool {
	for _, condition := range match.Headers {
		if strings.EqualFold(condition.Name, header) && condition.Expression == gatewayapi.ExpressionPresent {
			return true
		}
	}
	return false
}

func accessMatchesOverlap(first, second gatewayapi.AccessMatch) bool {
	for _, firstMatch := range first.Headers {
		for _, secondMatch := range second.Headers {
			if strings.EqualFold(firstMatch.Name, secondMatch.Name) && !headerMatchesOverlap(firstMatch, secondMatch) {
				return false
			}
		}
	}
	return true
}

func headerMatchesOverlap(first, second gatewayapi.MatchExpression) bool {
	if first.Expression == gatewayapi.ExpressionPresent || second.Expression == gatewayapi.ExpressionPresent {
		return true
	}
	for _, value := range matchValues(first) {
		if slices.Contains(matchValues(second), value) {
			return true
		}
	}
	return false
}

func tenantHeadersOverlap(first, second gatewayapi.AccessMatch) bool {
	for _, firstMatch := range first.Headers {
		if !strings.EqualFold(firstMatch.Name, "X-Tenant") {
			continue
		}
		for _, secondMatch := range second.Headers {
			if strings.EqualFold(secondMatch.Name, "X-Tenant") {
				return headerMatchesOverlap(firstMatch, secondMatch)
			}
		}
	}
	return false
}

func validateAccessGrants(field string, access resolvedAccess) error {
	if access.Authorization.ExtAuthz != nil {
		if access.Authorization.Grants != nil {
			return fmt.Errorf("%s.authorization must select exactly one of grants or ext_authz", field)
		}
		return nil
	}
	if len(access.Authorization.Grants) == 0 {
		return fmt.Errorf("%s.authorization.grants must not be empty", field)
	}
	selected := make(map[string]gatewayapi.Authenticator)
	for _, authenticator := range access.authenticators {
		selected[authenticator.Name] = authenticator
	}
	for index, grant := range access.Authorization.Grants {
		grantField := fmt.Sprintf("%s.authorization.grants[%d]", field, index)
		authenticator, exists := selected[grant.Authenticator]
		if !exists {
			return fmt.Errorf("%s.authenticator %q is not enabled by this access entry", grantField, grant.Authenticator)
		}
		if len(grant.Match.Attributes) == 0 && authenticator.MTLS == nil {
			return fmt.Errorf("%s.match.attributes must not be empty", grantField)
		}
		seen := make(map[string]bool)
		for attributeIndex, condition := range grant.Match.Attributes {
			name := condition.Name
			attributeField := fmt.Sprintf(attributeIndexFieldFormat, grantField+".match", attributeIndex)
			if seen[name] {
				return fmt.Errorf("%s duplicates attribute %q", attributeField, name)
			}
			seen[name] = true
			source, ok := authenticatorAttribute(authenticator, name)
			if !ok || !attributeNamePattern.MatchString(name) {
				return fmt.Errorf("%s is not declared by authenticator %q", attributeField, authenticator.Name)
			}
			if source.From.Kind() == attributeSourceHeader || source.From.Kind() == attributeSourceFixed {
				return fmt.Errorf("%s must use a verified credential attribute, not a %s source", attributeField, source.From.Kind())
			}
			if err := validateMatchExpression(attributeField, condition, true); err != nil {
				return err
			}
			if (condition.Expression == gatewayapi.ExpressionHas || condition.Expression == gatewayapi.ExpressionHasOneOf) && source.From.Kind() != "claim" {
				return fmt.Errorf("%s.expression %s requires a JWT claim source", attributeField, condition.Expression)
			}
			if condition.ValueFrom != nil {
				other, ok := authenticatorAttribute(authenticator, condition.ValueFrom.Scalar())
				if !ok {
					return fmt.Errorf("%s.value_from.attribute references undeclared attribute %q", attributeField, condition.ValueFrom.Scalar())
				}
				if other.From.Kind() == attributeSourceHeader && !accessMatchesHeader(access.Match, other.From.Scalar()) {
					return fmt.Errorf("%s.value_from.attribute header %q must be selected in match.headers", attributeField, other.From.Scalar())
				}
				if other.From.Kind() == attributeSourceFixed {
					return fmt.Errorf("%s.value_from.attribute cannot reference a fixed attribute", attributeField)
				}
			}
		}
	}
	return nil
}

func accessMatchesHeader(match gatewayapi.AccessMatch, header string) bool {
	for _, condition := range match.Headers {
		if strings.EqualFold(condition.Name, header) {
			return true
		}
	}
	return false
}

func validateAccessForwarding(field string, api gatewayapi.API, access resolvedAccess, services map[string]gatewayapi.ExternalAuthorizationService) error {
	for _, route := range api.Routes {
		if route.Processing == nil {
			continue
		}
		for _, mapping := range route.Processing.RequestHeaders {
			if apiHasFixedAttribute(api, mapping.From.Scalar()) {
				continue
			}
			if access.Authorization.ExtAuthz != nil {
				service := services[access.Authorization.ExtAuthz.Service]
				if extAuthzProvidesAttribute(access, service, mapping.From.Scalar()) {
					continue
				}
			}
			if len(access.authenticators) == 0 {
				return fmt.Errorf("%s does not provide processing attribute %q", field, mapping.From.Scalar())
			}
			for _, authenticator := range access.authenticators {
				if !providesAttributeAuthenticator(authenticator, mapping.From.Scalar()) {
					return fmt.Errorf("%s authenticator %q does not provide processing attribute %q", field, authenticator.Name, mapping.From.Scalar())
				}
			}
		}
	}
	return nil
}

func validatePublicAPIForwarding(field string, api gatewayapi.API) error {
	for _, route := range api.Routes {
		if route.Processing == nil {
			continue
		}
		for _, mapping := range route.Processing.RequestHeaders {
			if !apiHasFixedAttribute(api, mapping.From.Scalar()) {
				return fmt.Errorf("%s.public cannot forward non-fixed attribute %q", field, mapping.From.Scalar())
			}
		}
	}
	return nil
}

func validateUniqueReferences[V any](field string, names []string, known map[string]V) error {
	seen := make(map[string]bool)
	for _, name := range names {
		if _, ok := known[name]; !ok {
			return fmt.Errorf("%s references unknown name %q", field, name)
		}
		if seen[name] {
			return fmt.Errorf("%s duplicates name %q", field, name)
		}
		seen[name] = true
	}
	return nil
}

func cloneAPIBinding(binding gatewayapi.APIBinding) gatewayapi.APIBinding {
	binding.Access = cloneSlice(binding.Access, cloneAccess)
	binding.Processing = cloneConfigPointer(binding.Processing, cloneServerProcessing)
	binding.FaultInjection = cloneConfigPointer(binding.FaultInjection, cloneFaultInjectionConfig)
	return binding
}

func cloneAccess(access gatewayapi.Access) gatewayapi.Access {
	access.Match.Headers = cloneMatchExpressions(access.Match.Headers)
	access.Processing = cloneConfigPointer(access.Processing, cloneServerProcessing)
	access.Authentication = cloneConfigPointer(access.Authentication, cloneAuthentication)
	access.Authorization.Grants = cloneSlice(access.Authorization.Grants, cloneAuthorizationGrant)
	access.Authorization.ExtAuthz = clonePointer(access.Authorization.ExtAuthz)
	return access
}

func cloneAuthentication(authentication gatewayapi.Authentication) gatewayapi.Authentication {
	if authentication.JWT != nil {
		authentication.JWT = &gatewayapi.JWTAuthentication{Providers: slices.Clone(authentication.JWT.Providers)}
	}
	authentication.APIKey = clonePointer(authentication.APIKey)
	authentication.OIDC = clonePointer(authentication.OIDC)
	return authentication
}

func cloneAuthorizationGrant(grant gatewayapi.AuthorizationGrant) gatewayapi.AuthorizationGrant {
	grant.Match.Attributes = cloneMatchExpressions(grant.Match.Attributes)
	return grant
}

func cloneMatchExpressions(expressions []gatewayapi.MatchExpression) []gatewayapi.MatchExpression {
	return cloneSlice(expressions, cloneMatchExpression)
}

func cloneMatchExpression(condition gatewayapi.MatchExpression) gatewayapi.MatchExpression {
	condition.Value = cloneConfigPointer(condition.Value, func(value gatewayapi.MatchValue) gatewayapi.MatchValue {
		value.Items = slices.Clone(value.Items)
		return value
	})
	condition.ValueFrom = cloneConfigPointer(condition.ValueFrom, cloneSourceReference)
	return condition
}
