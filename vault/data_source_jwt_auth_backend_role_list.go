// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	// "fmt"
	"log"
	"strings"

	// "github.com/Azure/azure-sdk-for-go/sdk/azcore/arm/internal/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	// "github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
)

func jwtAuthBackendRoleListDataSource() *schema.Resource {
	resourceRolePolicies := &schema.Resource{
		Schema: map[string]*schema.Schema{
			"role": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    false,
				Description: "role",
			},
			"policies": {
				Type:     schema.TypeSet,
				Computed: true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
				Description: "List of policies",
			},
		},
	}

	fields := map[string]*schema.Schema{
		"prefix": {
			Type:        schema.TypeString,
			Optional:    true,
			Computed:    false,
			Description: "Prefix of the role",
		},
		"backend": {
			Type:     schema.TypeString,
			Optional: true,
			// Required:    true,
			Description: "Unique name of the auth backend to configure.",
			ForceNew:    true,
			Default:     "jwt",
			// standardise on no beginning or trailing slashes
			// StateFunc: func(v interface{}) string {
			// 	return strings.Trim(v.(string), "/")
			// },
		},
		"roles": {
			Type:     schema.TypeSet,
			Computed: true,
			Elem: &schema.Schema{
				Type: schema.TypeString,
			},
			Description: "List of roles",
		},
		"role_policies": {
			Type:        schema.TypeSet,
			Computed:    true,
			Elem:        resourceRolePolicies,
			Description: "Map of roles and associated policies",
		},
	}

	return &schema.Resource{
		Read:   provider.ReadWrapper(jwtAuthBackendRoleListDataSourceRead),
		Schema: fields,
	}
}

func jwtAuthBackendRoleListDataSourceRead(d *schema.ResourceData, meta any) error {
	client, e := provider.GetClient(d, meta)
	if e != nil {
		return e
	}
	prefix := d.Get("prefix").(string)
	path := d.Get("backend").(string)

	resp, err := client.Logical().List(path)
	if err != nil {
		return err
	}

	if resp == nil {
		log.Printf("[WARN] OIDC auth backend role %q not found, removing from state", path)
		d.SetId("")
		return nil
	}

	var roles []string
	var rolePolicies []map[string]interface{}

	if keys, ok := resp.Data["keys"].([]any); ok {
		for _, role := range keys {
			if !strings.HasPrefix(role.(string), prefix) {
				continue
			}
			roles = append(roles, role.(string))
			pathOidcRole := path + "/" + role.(string)
			listPolicies, err := client.Logical().Read(pathOidcRole)
			if err != nil {
				return err
			}
			if rawPolicies, ok := listPolicies.Data["token_policies"].([]interface{}); ok {
				set := schema.NewSet(schema.HashString, rawPolicies)
				rolePolicies = append(rolePolicies, map[string]interface{}{
					"role":     role.(string),
					"policies": set,
				})
			}
		}
	}

	// var roles []string
	// rolePolicies := make(map[string]interface{})

	// roles := []string{"role1", "role2"}
	// if err := d.Set("roles", roles); err != nil {
	// 	return fmt.Errorf("failed to set roles: %w", err)
	// }
	//
	// // fixed role_policies
	// rolePolicies := []map[string]interface{}{
	// 	{
	// 		"role": "role1",
	// 		"policies": schema.NewSet(
	// 			schema.HashString,
	// 			[]interface{}{"read", "write"},
	// 		),
	// 	},
	// 	{
	// 		"role": "role2",
	// 		"policies": schema.NewSet(
	// 			schema.HashString,
	// 			[]interface{}{"admin"},
	// 		),
	// 	},
	// }
	//
	// if err := d.Set("role_policies", rolePolicies); err != nil {
	// 	return fmt.Errorf("failed to set role_policies: %w", err)
	// }

	// roles = append(roles, "role-test")
	// set := schema.NewSet(schema.HashString, []interface{}{"toto"})
	// rolePolicies["role-test"] = set
	//
	// for k, v := range rolePolicies {
	// 	log.Printf("role_policies[%s] type = %T", k, v)
	// }
	d.Set("roles", roles)
	d.Set("role_policies", rolePolicies)
	d.SetId("static-id")

	// if err := d.Set("role_policies", rolePolicies); err != nil {
	// 	return fmt.Errorf("failed to set role_policies: %w", err)
	// }

	return nil
}
